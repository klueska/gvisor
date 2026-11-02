// Copyright 2023 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package nvproxy implements proxying for the Nvidia GPU Linux kernel driver:
// https://github.com/NVIDIA/open-gpu-kernel-modules.
//
// Supported Nvidia GPUs: T4, L4, A100, A10G and H100.
//
// Lock ordering:
//
// - nvproxy.fdsMu
// - rootClient.objsMu
//   - nvproxy.clientsMu
package nvproxy

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// Options holds arguments to Register.
type Options struct {
	// DriverVersion is the Nvidia GPU driver version.
	DriverVersion nvconf.DriverVersion

	// AllowUnsupportedDriver allows nvproxy to be initialized with an
	// unsupported driver version.
	AllowUnsupportedDriver bool

	// DriverCaps is the set of driver capabilities exposed to applications.
	DriverCaps nvconf.DriverCaps

	HostSettings *nvconf.HostSettings

	// MIGCapabilityDeviceMinors contains capability device minors assigned to
	// the sandbox. No unassigned NVIDIA capability devices are registered.
	MIGCapabilityDeviceMinors []uint32

	// MIGCapabilityContainerName identifies the container that owns the
	// initial MIG capability devices.
	MIGCapabilityContainerName string

	// If UseDevGofer is true, open device files via gofer.
	UseDevGofer bool
}

// Register registers all devices implemented by this package, and specified by
// opts, in vfsObj. If it succeeds, it returns information about registered
// devices; the returned DeviceInfo must not be mutated.
func Register(vfsObj *vfs.VirtualFilesystem, opts *Options) (*DeviceInfo, error) {
	// The kernel driver's interface is unstable, so only allow versions of the
	// driver that are known to be supported.
	log.Infof("NVIDIA driver version: %s", opts.DriverVersion)
	abiEntry, ok := abis[opts.DriverVersion]
	if !ok {
		return nil, fmt.Errorf("unsupported Nvidia driver version: %s", opts.DriverVersion)
	}
	if !abiEntry.supported {
		if !opts.AllowUnsupportedDriver {
			return nil, fmt.Errorf("unsupported Nvidia driver version: %s", opts.DriverVersion)
		}
		log.Warningf("NVIDIA driver version %s is not officially supported", opts.DriverVersion)
	}
	if opts.DriverCaps == 0 {
		log.Warningf("nvproxy: NVIDIA driver capability set is empty; all GPU operations will fail")
	}
	for _, minor := range opts.MIGCapabilityDeviceMinors {
		if !slices.ContainsFunc(opts.HostSettings.MIGCapabilities, func(capability nvconf.MIGCapability) bool {
			return capability.Minor == minor
		}) {
			return nil, fmt.Errorf("NVIDIA capability minor %d is not an assigned MIG instance capability", minor)
		}
	}
	nvp := &nvproxy{
		abi:                             abiEntry.cons(),
		version:                         opts.DriverVersion,
		capsEnabled:                     opts.DriverCaps,
		useDevGofer:                     opts.UseDevGofer,
		procDriverNvidiaParams:          opts.HostSettings.ProcDriverNvidiaParams,
		procDriverNvidiaMIGCapabilities: make(map[string]string),
		migCapabilityAssignments:        make(map[string]map[string]struct{}),
		frontendFDs:                     make(map[*frontendFD]struct{}),
		clients:                         make(map[nvgpu.Handle]*rootClient),
	}
	// Force ModifyDeviceFiles in /proc/driver/nvidia/params to 0. This is
	// consistent with libnvidia-container's src/nvc_mount.c:mount_procfs().
	nvp.procDriverNvidiaParams = strings.Replace(nvp.procDriverNvidiaParams, "ModifyDeviceFiles: 1", "ModifyDeviceFiles: 0", 1)

	for minor := uint32(0); minor <= nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX; minor++ {
		dev := &frontendDevice{
			nvp:   nvp,
			minor: minor,
		}
		nvp.regularDevs[minor] = dev
		if err := vfsObj.RegisterDevice(vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, minor, dev, &vfs.RegisterDeviceOptions{
			GroupName: "nvidia",
		}); err != nil {
			return nil, err
		}
	}
	if err := vfsObj.RegisterDevice(vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, &frontendDevice{
		nvp:   nvp,
		minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE,
	}, &vfs.RegisterDeviceOptions{
		GroupName: "nvidiactl",
	}); err != nil {
		return nil, err
	}
	if opts.DriverCaps&nvconf.CapDisplay != 0 {
		if err := vfsObj.RegisterDevice(vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_MODESET_DEVICE, &modesetDevice{
			nvp: nvp,
		}, &vfs.RegisterDeviceOptions{
			GroupName: "nvidia-modeset",
		}); err != nil {
			return nil, err
		}
	}

	uvmDevMajor, err := vfsObj.GetDynamicCharDevMajor()
	if err != nil {
		return nil, fmt.Errorf("allocating device major number for nvidia-uvm: %w", err)
	}
	nvp.devInfo.UVMDevMajor = uvmDevMajor
	if err := vfsObj.RegisterDevice(vfs.CharDevice, uvmDevMajor, nvgpu.NVIDIA_UVM_PRIMARY_MINOR_NUMBER, &uvmDevice{
		nvp: nvp,
	}, &vfs.RegisterDeviceOptions{
		GroupName: "nvidia-uvm",
	}); err != nil {
		return nil, err
	}
	if opts.DriverCaps&nvconf.CapProfiling != 0 {
		if err := vfsObj.RegisterDevice(vfs.CharDevice, uvmDevMajor, nvgpu.NVIDIA_UVM_TOOLS_MINOR_NUMBER, &uvmToolsDevice{
			nvp: nvp,
		}, &vfs.RegisterDeviceOptions{
			GroupName: "nvidia-uvm",
		}); err != nil {
			return nil, err
		}
		nvp.devInfo.HaveUVMTools = true
	}

	capsDeviceMinors := slices.Clone(opts.MIGCapabilityDeviceMinors)
	if opts.DriverCaps&nvconf.CapFabricIMEXManagement != 0 {
		if !opts.HostSettings.HaveFabricIMEXManagement {
			return nil, fmt.Errorf("driver capability %s is enabled, but fabric-imex-mgmt device minor number is unavailable", nvconf.CapFabricIMEXManagement)
		}
		capsDeviceMinors = append(capsDeviceMinors, opts.HostSettings.FabricIMEXManagementDevMinor)
		nvp.devInfo.HaveFabricIMEXManagement = true
		nvp.devInfo.FabricIMEXManagementDevMinor = opts.HostSettings.FabricIMEXManagementDevMinor
		if opts.HostSettings.HaveMNCCManagement {
			capsDeviceMinors = append(capsDeviceMinors, opts.HostSettings.MNCCManagementDevMinor)
			nvp.devInfo.HaveMNCCManagement = true
			nvp.devInfo.MNCCManagementDevMinor = opts.HostSettings.MNCCManagementDevMinor
		}
	}
	if len(capsDeviceMinors) != 0 {
		capabilityPaths := make(map[uint32]string, len(opts.HostSettings.MIGCapabilities))
		for _, capability := range opts.HostSettings.MIGCapabilities {
			capabilityPaths[capability.Minor] = capability.Path
		}
		slices.Sort(capsDeviceMinors)
		capsDeviceMinors = slices.Compact(capsDeviceMinors)
		capsDevMajor, err := vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			return nil, fmt.Errorf("allocating device major number for nvidia-caps: %w", err)
		}
		nvp.devInfo.CapsDevMajor = capsDevMajor
		for _, minor := range capsDeviceMinors {
			if err := vfsObj.RegisterDevice(vfs.CharDevice, capsDevMajor, minor, &openOnlyDevice{
				nvp:               nvp,
				relpath:           fmt.Sprintf("nvidia-caps/nvidia-cap%d", minor),
				migCapability:     slices.Contains(opts.MIGCapabilityDeviceMinors, minor),
				migCapabilityPath: capabilityPaths[minor],
			}, &vfs.RegisterDeviceOptions{
				GroupName: "nvidia-caps",
			}); err != nil {
				return nil, err
			}
		}
	}
	for _, capability := range opts.HostSettings.MIGCapabilities {
		if slices.Contains(opts.MIGCapabilityDeviceMinors, capability.Minor) {
			nvp.procDriverNvidiaMIGCapabilities[capability.Path] = procfsCapability(capability.Minor, capability.Mode)
			if nvp.migCapabilityAssignments[opts.MIGCapabilityContainerName] == nil {
				nvp.migCapabilityAssignments[opts.MIGCapabilityContainerName] = make(map[string]struct{})
			}
			nvp.migCapabilityAssignments[opts.MIGCapabilityContainerName][capability.Path] = struct{}{}
		}
	}

	if imexChannelCount := opts.HostSettings.IMEXChannelCount(); imexChannelCount != 0 {
		capsIMEXChannelsDevMajor, err := vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			return nil, fmt.Errorf("allocating device major number for nvidia-caps-imex-channels: %w", err)
		}
		nvp.devInfo.CapsIMEXChannelsDevMajor = capsIMEXChannelsDevMajor
		for minor := range imexChannelCount {
			if err := vfsObj.RegisterDevice(vfs.CharDevice, capsIMEXChannelsDevMajor, minor, &openOnlyDevice{
				nvp:     nvp,
				relpath: fmt.Sprintf("nvidia-caps-imex-channels/channel%d", minor),
			}, &vfs.RegisterDeviceOptions{
				GroupName: "nvidia-caps-imex-channels",
			}); err != nil {
				return nil, err
			}
		}
	}

	return &nvp.devInfo, nil
}

// RegisterMIGCapabilities adds only the assigned MIG capability devices for a
// container joining an existing sandbox. Kubernetes starts its pause sandbox
// before GPU resources are assigned to the application container.
func RegisterMIGCapabilities(vfsObj *vfs.VirtualFilesystem, hostSettings *nvconf.HostSettings, minors []uint32, containerName string) (*DeviceInfo, error) {
	nvp := nvproxyFromVFS(vfsObj)
	if nvp == nil {
		return nil, fmt.Errorf("NVIDIA proxy is not registered")
	}
	if len(minors) == 0 {
		return &nvp.devInfo, nil
	}

	assigned := make(map[uint32]nvconf.MIGCapability, len(hostSettings.MIGCapabilities))
	for _, capability := range hostSettings.MIGCapabilities {
		assigned[capability.Minor] = capability
	}
	for _, minor := range minors {
		if _, ok := assigned[minor]; !ok {
			return nil, fmt.Errorf("NVIDIA capability minor %d is not an assigned MIG instance capability", minor)
		}
	}

	nvp.migMu.Lock()
	defer nvp.migMu.Unlock()
	if nvp.devInfo.CapsDevMajor == 0 {
		major, err := vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			return nil, fmt.Errorf("allocating device major number for nvidia-caps: %w", err)
		}
		nvp.devInfo.CapsDevMajor = major
	}
	if nvp.migCapabilityAssignments[containerName] == nil {
		nvp.migCapabilityAssignments[containerName] = make(map[string]struct{})
	}
	for _, minor := range minors {
		capability := assigned[minor]
		if existing := vfsObj.GetRegisteredDevice(vfs.CharDevice, nvp.devInfo.CapsDevMajor, minor); existing != nil {
			device, ok := existing.(*openOnlyDevice)
			if !ok || device.nvp != nvp || !device.migCapability || device.migCapabilityPath != capability.Path {
				return nil, fmt.Errorf("NVIDIA capability minor %d is already assigned to another device type", minor)
			}
		} else if err := vfsObj.RegisterDevice(vfs.CharDevice, nvp.devInfo.CapsDevMajor, minor, &openOnlyDevice{
			nvp:               nvp,
			relpath:           fmt.Sprintf("nvidia-caps/nvidia-cap%d", minor),
			migCapability:     true,
			migCapabilityPath: capability.Path,
		}, &vfs.RegisterDeviceOptions{GroupName: "nvidia-caps"}); err != nil {
			return nil, err
		}
		nvp.procDriverNvidiaMIGCapabilities[capability.Path] = procfsCapability(capability.Minor, capability.Mode)
		nvp.migCapabilityAssignments[containerName][capability.Path] = struct{}{}
	}
	return &nvp.devInfo, nil
}

// DeviceInfo contains information on registered nvproxy devices.
//
// +stateify savable
type DeviceInfo struct {
	// CapsDevMajor is nvidia-caps' device major number. If CapsDevMajor is 0,
	// nvidia-caps is not enabled.
	CapsDevMajor uint32

	// If HaveFabricIMEXManagement is true, FabricIMEXManagementDevMinor is the
	// fabric-imex-mgmt capability's device minor number, which matches the
	// value on the host. (Its device major number is CapsDevMajor, which must
	// be non-zero and might not match the host's value.)
	HaveFabricIMEXManagement     bool
	FabricIMEXManagementDevMinor uint32

	// If HaveMNCCManagement is true, MNCCManagementDevMinor is the mncc-mgmt
	// capability's device minor number, which matches the value on the host.
	HaveMNCCManagement     bool
	MNCCManagementDevMinor uint32

	// CapsIMEXChannelsDevMajor is nvidia-caps-imex-channels's device major
	// number. If CapsIMEXChannelsDevMajor is 0, nvidia-caps-imex-channels is
	// not enabled.
	CapsIMEXChannelsDevMajor uint32

	// UVMDevMajor is nvidia-uvm's device major number. If UVMDevMajor is 0,
	// nvidia-uvm is enabled.
	UVMDevMajor uint32

	// HaveUVMTools is true if nvidia-uvm-tools is enabled, with device major
	// number UVMDevMajor.
	HaveUVMTools bool
}

// DeviceInfoFromVFS returns device information for nvproxy devices registered
// in vfsObj. The returned DeviceInfo must not be mutated. If DeviceInfoFromVFS
// returns nil, nvproxy.Register(vfsObj) has not been called.
func DeviceInfoFromVFS(vfsObj *vfs.VirtualFilesystem) *DeviceInfo {
	if nvp := nvproxyFromVFS(vfsObj); nvp != nil {
		return &nvp.devInfo
	}
	return nil
}

// +stateify savable
type nvproxy struct {
	abi                             *driverABI `state:"nosave"`
	version                         nvconf.DriverVersion
	capsEnabled                     nvconf.DriverCaps
	useDevGofer                     bool
	procDriverNvidiaParams          string
	procDriverNvidiaMIGCapabilities map[string]string
	migCapabilityAssignments        map[string]map[string]struct{}
	migMu                           sync.RWMutex `state:"nosave"`
	devInfo                         DeviceInfo
	regularDevs                     [nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX + 1]*frontendDevice

	fdsMu       fdsMutex `state:"nosave"`
	frontendFDs map[*frontendFD]struct{}

	clientsMu sync.RWMutex `state:"nosave"`
	clients   map[nvgpu.Handle]*rootClient
}

func nvproxyFromVFS(vfsObj *vfs.VirtualFilesystem) *nvproxy {
	ctlDeviceAny := vfsObj.GetRegisteredDevice(vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE)
	if ctlDeviceAny == nil {
		// nvproxy.Register() was never called.
		return nil
	}
	ctlDevice, ok := ctlDeviceAny.(*frontendDevice)
	if !ok {
		// Something else took nvidiactl's device number, which is surprising
		// but also implies that nvproxy.Register() was never called.
		return nil
	}
	return ctlDevice.nvp
}

type marshalPtr[T any] interface {
	*T
	marshal.Marshallable
}

func addrFromP64(p nvgpu.P64) hostarch.Addr {
	return hostarch.Addr(uintptr(uint64(p)))
}

type hasFrontendFDPtr[T any] interface {
	marshalPtr[T]
	nvgpu.HasFrontendFD
}

type hasStatusPtr[T any] interface {
	marshalPtr[T]
	nvgpu.HasStatus
}

type hasFrontendFDAndStatusPtr[T any] interface {
	marshalPtr[T]
	nvgpu.HasFrontendFD
	nvgpu.HasStatus
}

type hasCtrlInfoListPtr[T any] interface {
	marshalPtr[T]
	nvgpu.HasCtrlInfoList
}

type hasPOsEventPtr[T any] interface {
	marshalPtr[T]
	nvgpu.HasPOsEvent
}

type hasCapDescriptorPtr[T any] interface {
	marshalPtr[T]
	nvgpu.HasCapDescriptor
}

// NvidiaDeviceFD is an interface that should be implemented by all
// vfs.FileDescriptionImpl of Nvidia devices.
type NvidiaDeviceFD interface {
	IsNvidiaDeviceFD()
}

// assignedGPUIDs maps the calling container's regular device minors to the
// opaque GPU IDs returned by RM. Query both for each discovery request so
// that a restore onto different devices cannot leave a stale assignment.
func (fi *frontendIoctlState) assignedGPUIDs() (map[uint32]struct{}, error) {
	var devClient *devutil.GoferClient
	if fi.fd.dev.nvp.useDevGofer {
		devClient = devutil.GoferClientFromContext(fi.ctx)
		if devClient == nil {
			return nil, linuxerr.ENOENT
		}
	}
	var cards [nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo
	if err := readCardInfo(uintptr(fi.fd.hostFD), &cards); err != nil {
		return nil, err
	}
	ids := make(map[uint32]struct{})
	for _, card := range cards {
		if card.Valid == 0 || card.MinorNumber > nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX {
			continue
		}
		name := fmt.Sprintf("nvidia%d", card.MinorNumber)
		var assigned bool
		var err error
		if devClient != nil {
			assigned, err = devClient.HasCharDevice(fi.ctx, name, nvgpu.NV_MAJOR_DEVICE_NUMBER, card.MinorNumber)
		} else {
			assigned, err = canOpenHostGPU(name, card.MinorNumber)
		}
		if err != nil {
			return nil, err
		}
		if assigned {
			ids[card.GPUID] = struct{}{}
		}
	}
	return ids, nil
}

// canOpenHostGPU checks the direct host /dev path when no gofer is used.
func canOpenHostGPU(name string, minor uint32) (bool, error) {
	fd, err := unix.Openat(-1, filepath.Join("/dev", name), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		switch err {
		case unix.ENOENT, unix.EACCES, unix.EPERM, unix.ELOOP:
			return false, nil
		default:
			return false, err
		}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && unix.Major(st.Rdev) == nvgpu.NV_MAJOR_DEVICE_NUMBER && unix.Minor(st.Rdev) == minor, nil
}

func openHostDevFile(ctx context.Context, relpath string, useDevGofer bool, openFlags uint32) (int32, string, error) {
	if useDevGofer {
		devClient := devutil.GoferClientFromContext(ctx)
		if devClient == nil {
			ctx.Warningf("nvproxy: failed to open device gofer %s: devutil.CtxDevGoferClient is not set", relpath)
			return -1, "", linuxerr.ENOENT
		}
		containerName := devClient.ContainerName()
		hostFD, err := devClient.OpenAt(ctx, relpath, openFlags)
		if err != nil {
			ctx.Warningf("nvproxy: failed to open device gofer %s: %v", relpath, err)
			return -1, "", err
		}
		return int32(hostFD), containerName, nil
	}
	abspath := filepath.Join("/dev", relpath)
	hostFD, err := unix.Openat(-1, abspath, int(openFlags&unix.O_ACCMODE|unix.O_NOFOLLOW), 0)
	if err != nil {
		ctx.Warningf("nvproxy: failed to open host %s: %v", abspath, err)
		return -1, "", err
	}
	return int32(hostFD), "", nil
}
