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

package nvproxy

import (
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestInit(t *testing.T) {
	// Test that initializing all driverABI works (does not panic or anything).
	Init()
	for _, abi := range abis {
		abi.cons()
	}
}

func TestRegisterModesetRequiresDisplayCapability(t *testing.T) {
	Init()
	for _, tc := range []struct {
		name string
		caps nvconf.DriverCaps
		want bool
	}{
		{name: "without-display", caps: nvconf.CapCompute | nvconf.CapGraphics},
		{name: "with-display", caps: nvconf.CapCompute | nvconf.CapGraphics | nvconf.CapDisplay, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var vfsObj vfs.VirtualFilesystem
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VirtualFilesystem.Init() failed: %v", err)
			}
			defer vfsObj.Release(ctx)
			if _, err := Register(&vfsObj, &Options{
				DriverVersion: LatestDriver(),
				DriverCaps:    tc.caps,
				HostSettings:  &nvconf.HostSettings{},
			}); err != nil {
				t.Fatalf("Register() failed: %v", err)
			}
			device := vfsObj.GetRegisteredDevice(vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_MODESET_DEVICE)
			if got := device != nil; got != tc.want {
				t.Fatalf("modeset registered: got %v, want %v", got, tc.want)
			}
			if tc.want {
				if _, ok := device.(*modesetDevice); !ok {
					t.Fatalf("unexpected modeset device type: %T", device)
				}
			}
		})
	}
}

func TestModesetRejectsHostIoctls(t *testing.T) {
	fd := &modesetFD{}
	if _, err := fd.Ioctl(context.Background(), nil, 0, arch.SyscallArguments{}); err != linuxerr.EPERM {
		t.Fatalf("modeset ioctl returned %v, want EPERM", err)
	}
}

func TestPageableMemoryQuerySupportsCompute(t *testing.T) {
	Init()
	for version, entry := range abis {
		handler, ok := entry.cons().uvmIoctl[nvgpu.UVM_PAGEABLE_MEM_ACCESS_ON_GPU]
		if !ok {
			t.Errorf("driver %s does not provide the pageable memory query", version)
			continue
		}
		for _, capability := range []nvconf.DriverCaps{
			nvconf.CapCompute,
			nvconf.CapUtility,
			nvconf.CapVideo,
		} {
			if handler.capSet&capability == 0 {
				t.Errorf("driver %s rejects pageable memory queries with %s", version, capability)
			}
		}
		if handler.capSet&nvconf.CapFabricIMEXManagement != 0 {
			t.Errorf("driver %s incorrectly grants privileged fabric management", version)
		}
	}
}

func TestPopulatePageableLayoutAndCapabilities(t *testing.T) {
	var params nvgpu.UVM_POPULATE_PAGEABLE_PARAMS
	if got := unsafe.Sizeof(params); got != 24 {
		t.Fatalf("pageable population size: got %d, want 24", got)
	}
	if got := unsafe.Offsetof(params.Flags); got != 16 {
		t.Errorf("pageable population flags offset: got %d, want 16", got)
	}
	if got := unsafe.Offsetof(params.RMStatus); got != 20 {
		t.Errorf("pageable population status offset: got %d, want 20", got)
	}
	Init()
	for version, entry := range abis {
		handler, ok := entry.cons().uvmIoctl[nvgpu.UVM_POPULATE_PAGEABLE]
		if !ok {
			t.Errorf("driver %s does not provide pageable memory population", version)
			continue
		}
		if want := nvconf.CapCompute | nvconf.CapUtility; handler.capSet != want {
			t.Errorf("driver %s pageable population capabilities: got %s, want %s", version, handler.capSet, want)
		}
	}
}

func TestVideoHeapOSDescriptorLayout(t *testing.T) {
	var descriptor nvgpu.NVOS32AllocOsDesc
	if got := unsafe.Offsetof(descriptor.Descriptor); got != 24 {
		t.Fatalf("descriptor offset: got %d, want 24", got)
	}
	if got := unsafe.Offsetof(descriptor.Limit); got != 32 {
		t.Fatalf("descriptor limit offset: got %d, want 32", got)
	}
	if got := unsafe.Offsetof(descriptor.DescriptorType); got != 40 {
		t.Fatalf("descriptor type offset: got %d, want 40", got)
	}
	if got := unsafe.Sizeof(descriptor); got != 48 {
		t.Fatalf("descriptor size: got %d, want 48", got)
	}
}

func TestRegisterMIGCapabilities(t *testing.T) {
	Init()
	ctx := context.Background()
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init() failed: %v", err)
	}
	defer vfsObj.Release(ctx)

	hostSettings := &nvconf.HostSettings{
		ProcDriverNvidiaParams:       "ModifyDeviceFiles: 1\n",
		HaveFabricIMEXManagement:     true,
		FabricIMEXManagementDevMinor: 11,
		MIGCapabilities: []nvconf.MIGCapability{
			{Path: "capabilities/gpu0/mig/gi1/access", Minor: 11, Mode: 0o400},
			{Path: "capabilities/gpu0/mig/gi1/ci2/access", Minor: 12, Mode: 0o444},
			{Path: "capabilities/gpu0/mig/gi3/access", Minor: 13, Mode: 0o400},
		},
	}
	devInfo, err := Register(&vfsObj, &Options{
		DriverVersion:             LatestDriver(),
		DriverCaps:                nvconf.CapCompute | nvconf.CapFabricIMEXManagement,
		HostSettings:              hostSettings,
		MIGCapabilityDeviceMinors: []uint32{12, 11, 12},
	})
	if err != nil {
		t.Fatalf("Register() failed: %v", err)
	}
	if devInfo.CapsDevMajor == 0 {
		t.Fatal("Register() did not allocate an NVIDIA capability major")
	}
	for _, minor := range []uint32{11, 12} {
		device := vfsObj.GetRegisteredDevice(vfs.CharDevice, devInfo.CapsDevMajor, minor)
		if device == nil {
			t.Errorf("MIG capability minor %d was not registered", minor)
			continue
		}
		if !device.(*openOnlyDevice).migCapability {
			t.Errorf("MIG capability minor %d was not marked as an assigned MIG capability", minor)
		}
	}
	if device := vfsObj.GetRegisteredDevice(vfs.CharDevice, devInfo.CapsDevMajor, 13); device != nil {
		t.Error("unassigned MIG capability minor 13 was registered")
	}
	procInfo := ProcfsInfoFromVFS(&vfsObj)
	for _, path := range []string{"capabilities/gpu0/mig/gi1/access", "capabilities/gpu0/mig/gi1/ci2/access"} {
		contents, ok := procInfo.StaticFiles[path]
		if !ok {
			t.Errorf("assigned capability %q is absent from procfs", path)
			continue
		}
		if !strings.Contains(contents, "DeviceFileModify: 0\n") {
			t.Errorf("capability %q permits device-file modification: %q", path, contents)
		}
	}
	if _, ok := procInfo.StaticFiles["capabilities/gpu0/mig/gi3/access"]; ok {
		t.Error("unassigned MIG capability was exposed in procfs")
	}
	if _, ok := procInfo.StaticFiles["capabilities/fabric-imex-mgmt"]; !ok {
		t.Error("fabric IMEX capability disappeared when MIG capabilities were enabled")
	}
}

func TestRegisterRejectsUnadvertisedMIGCapabilities(t *testing.T) {
	Init()
	ctx := context.Background()
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init() failed: %v", err)
	}
	defer vfsObj.Release(ctx)

	_, err := Register(&vfsObj, &Options{
		DriverVersion: LatestDriver(),
		DriverCaps:    nvconf.CapCompute,
		HostSettings: &nvconf.HostSettings{MIGCapabilities: []nvconf.MIGCapability{
			{Path: "capabilities/gpu0/mig/gi1/access", Minor: 11, Mode: 0o400},
		}},
		MIGCapabilityDeviceMinors: []uint32{1},
	})
	if err == nil {
		t.Fatal("Register() unexpectedly accepted a non-MIG capability device")
	}
}

func TestRegisterMIGCapabilitiesForSubcontainers(t *testing.T) {
	Init()
	ctx := context.Background()
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init() failed: %v", err)
	}
	defer vfsObj.Release(ctx)

	devInfo, err := Register(&vfsObj, &Options{
		DriverVersion: LatestDriver(),
		DriverCaps:    nvconf.CapCompute,
		HostSettings:  &nvconf.HostSettings{ProcDriverNvidiaParams: "ModifyDeviceFiles: 1\n"},
	})
	if err != nil {
		t.Fatalf("Register() failed: %v", err)
	}
	if devInfo.CapsDevMajor != 0 {
		t.Fatalf("GPU-free pause sandbox unexpectedly registered capability major %d", devInfo.CapsDevMajor)
	}

	hostSettings := &nvconf.HostSettings{MIGCapabilities: []nvconf.MIGCapability{
		{Path: "capabilities/gpu0/mig/gi1/access", Minor: 11, Mode: 0o400},
		{Path: "capabilities/gpu0/mig/gi1/ci0/access", Minor: 12, Mode: 0o444},
		{Path: "capabilities/gpu0/mig/gi2/access", Minor: 21, Mode: 0o400},
		{Path: "capabilities/gpu0/mig/gi2/ci0/access", Minor: 22, Mode: 0o444},
	}}
	if _, err := RegisterMIGCapabilities(&vfsObj, hostSettings, []uint32{11, 12}, "first"); err != nil {
		t.Fatalf("RegisterMIGCapabilities(first) failed: %v", err)
	}
	if devInfo.CapsDevMajor == 0 {
		t.Fatal("application container did not register an NVIDIA capability major")
	}
	if _, err := RegisterMIGCapabilities(&vfsObj, hostSettings, []uint32{21, 22}, "second"); err != nil {
		t.Fatalf("RegisterMIGCapabilities(second) failed: %v", err)
	}

	for _, tc := range []struct {
		container string
		assigned  []string
		rejected  []string
	}{
		{
			container: "first",
			assigned:  []string{"capabilities/gpu0/mig/gi1/access", "capabilities/gpu0/mig/gi1/ci0/access"},
			rejected:  []string{"capabilities/gpu0/mig/gi2/access", "capabilities/gpu0/mig/gi2/ci0/access"},
		},
		{
			container: "second",
			assigned:  []string{"capabilities/gpu0/mig/gi2/access", "capabilities/gpu0/mig/gi2/ci0/access"},
			rejected:  []string{"capabilities/gpu0/mig/gi1/access", "capabilities/gpu0/mig/gi1/ci0/access"},
		},
	} {
		t.Run(tc.container, func(t *testing.T) {
			procInfo := ProcfsInfoFromVFSForContainer(&vfsObj, tc.container)
			for _, path := range tc.assigned {
				if _, ok := procInfo.StaticFiles[path]; !ok {
					t.Errorf("assigned capability %q is absent from procfs", path)
				}
			}
			for _, path := range tc.rejected {
				if _, ok := procInfo.StaticFiles[path]; ok {
					t.Errorf("sibling capability %q was exposed", path)
				}
			}
		})
	}
	if _, err := RegisterMIGCapabilities(&vfsObj, hostSettings, []uint32{1}, "malicious"); err == nil {
		t.Fatal("RegisterMIGCapabilities() unexpectedly accepted a non-MIG capability")
	}
	if device := vfsObj.GetRegisteredDevice(vfs.CharDevice, devInfo.CapsDevMajor, 1); device != nil {
		t.Error("rejected non-MIG capability was registered")
	}
}

func TestRegisterMIGCapabilitiesConcurrent(t *testing.T) {
	Init()
	ctx := context.Background()
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init() failed: %v", err)
	}
	defer vfsObj.Release(ctx)
	if _, err := Register(&vfsObj, &Options{
		DriverVersion: LatestDriver(),
		DriverCaps:    nvconf.CapCompute,
		HostSettings:  &nvconf.HostSettings{},
	}); err != nil {
		t.Fatalf("Register() failed: %v", err)
	}

	hostSettings := &nvconf.HostSettings{MIGCapabilities: []nvconf.MIGCapability{
		{Path: "capabilities/gpu0/mig/gi1/access", Minor: 11, Mode: 0o400},
		{Path: "capabilities/gpu0/mig/gi1/ci0/access", Minor: 12, Mode: 0o444},
		{Path: "capabilities/gpu0/mig/gi2/access", Minor: 21, Mode: 0o400},
		{Path: "capabilities/gpu0/mig/gi2/ci0/access", Minor: 22, Mode: 0o444},
	}}
	assignments := []struct {
		container string
		minors    []uint32
		assigned  string
		rejected  string
	}{
		{container: "first", minors: []uint32{11, 12}, assigned: "capabilities/gpu0/mig/gi1/access", rejected: "capabilities/gpu0/mig/gi2/access"},
		{container: "second", minors: []uint32{21, 22}, assigned: "capabilities/gpu0/mig/gi2/access", rejected: "capabilities/gpu0/mig/gi1/access"},
	}

	var wg sync.WaitGroup
	for _, assignment := range assignments {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := RegisterMIGCapabilities(&vfsObj, hostSettings, assignment.minors, assignment.container); err != nil {
				t.Errorf("RegisterMIGCapabilities(%q) failed: %v", assignment.container, err)
				return
			}
			proc := ProcfsInfoFromVFSForContainer(&vfsObj, assignment.container)
			if _, ok := proc.StaticFiles[assignment.assigned]; !ok {
				t.Errorf("container %q cannot see assigned capability %q", assignment.container, assignment.assigned)
			}
			if _, ok := proc.StaticFiles[assignment.rejected]; ok {
				t.Errorf("container %q can see sibling capability %q", assignment.container, assignment.rejected)
			}
		}()
	}
	wg.Wait()
}

func TestMIGDriverABI(t *testing.T) {
	Init()
	for version, entry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := entry.cons()
			for _, class := range []nvgpu.ClassID{
				nvgpu.AMPERE_SMC_PARTITION_REF,
				nvgpu.AMPERE_SMC_EXEC_PARTITION_REF,
			} {
				if handler := abi.allocationClass[class]; handler.handler == nil || handler.capSet&nvconf.CapCompute == 0 {
					t.Errorf("MIG allocation class %#x is unavailable to compute workloads", class)
				}
			}
			for _, command := range []uint32{
				nvgpu.NV0000_CTRL_CMD_CLIENT_GET_HANDLE_INFO,
				nvgpu.NV2080_CTRL_CMD_GPU_GET_PARTITIONS,
				nvgpu.NV2080_CTRL_CMD_GPU_DESCRIBE_PARTITIONS,
				nvgpu.NV2080_CTRL_CMD_GPU_GET_COMPUTE_PROFILES,
				nvgpu.NVC637_CTRL_CMD_EXEC_PARTITIONS_GET,
				nvgpu.NVC637_CTRL_EXEC_PARTITIONS_GET_ACTIVE_IDS,
				nvgpu.NVC638_CTRL_CMD_GET_UUID,
			} {
				if handler := abi.controlCmd[command]; handler.handler == nil || handler.capSet&nvconf.CapCompute == 0 {
					t.Errorf("MIG control command %#x is unavailable to compute workloads", command)
				}
			}
			_, haveGPUInstanceUUID := abi.controlCmd[nvgpu.NVC637_CTRL_CMD_GET_UUID]
			if want := version.Major() >= 550; haveGPUInstanceUUID != want {
				t.Errorf("GPU instance UUID support = %t, want %t", haveGPUInstanceUUID, want)
			}
			for _, managementCommand := range []uint32{0xc6370101, 0xc6370102, 0xc6370105, 0xc6370106} {
				if _, ok := abi.controlCmd[managementCommand]; ok {
					t.Errorf("privileged MIG management command %#x was exposed", managementCommand)
				}
			}
		})
	}
}

func TestAmpereGraphicsDriverABI(t *testing.T) {
	Init()
	for version, entry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := entry.cons()
			info := abi.getInfo()
			for _, tc := range []struct {
				class nvgpu.ClassID
				name  string
			}{
				{nvgpu.NVA083_GRID_DISPLAYLESS, "NVA083_GRID_DISPLAYLESS"},
				{nvgpu.AMPERE_B, "AMPERE_B"},
			} {
				handler := abi.allocationClass[tc.class]
				if handler.handler == nil {
					t.Errorf("graphics allocation class %s is unavailable", tc.name)
					continue
				}
				if handler.capSet != nvconf.CapGraphics {
					t.Errorf("graphics allocation class %s has capabilities %v, want graphics only", tc.name, handler.capSet)
				}
				if allocationInfo, ok := info.AllocationInfos[tc.class]; !ok || allocationInfo.Name != tc.name {
					t.Errorf("graphics allocation class %s has ABI metadata %q, present=%t", tc.name, allocationInfo.Name, ok)
				}
			}
		})
	}
}

func TestGRIDDriverABI(t *testing.T) {
	Init()
	for version, entry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := entry.cons()
			info := abi.getInfo()

			vgpuHandler := abi.allocationClass[nvgpu.KEPLER_DEVICE_VGPU]
			if vgpuHandler.handler == nil || vgpuHandler.capSet&nvconf.CapCompute == 0 {
				t.Errorf("vGPU device allocation class is unavailable to compute workloads")
			}
			if allocationInfo, ok := info.AllocationInfos[nvgpu.KEPLER_DEVICE_VGPU]; !ok || allocationInfo.Name != "KEPLER_DEVICE_VGPU" {
				t.Errorf("vGPU device allocation class has ABI metadata %q, present=%t", allocationInfo.Name, ok)
			}
			if handler := abi.controlCmd[nvgpu.NVA080_CTRL_CMD_VGPU_GET_CONFIG]; handler.handler == nil || handler.capSet&nvconf.CapCompute == 0 {
				t.Errorf("vGPU configuration command is unavailable to compute workloads")
			}
			if commandInfo, ok := info.ControlInfos[nvgpu.NVA080_CTRL_CMD_VGPU_GET_CONFIG]; !ok || commandInfo.Name != "NVA080_CTRL_CMD_VGPU_GET_CONFIG" {
				t.Errorf("vGPU configuration command has ABI metadata %q, present=%t", commandInfo.Name, ok)
			}

			mapperHandler := abi.allocationClass[nvgpu.NV_MEMORY_MAPPER]
			if mapperHandler.handler == nil || mapperHandler.capSet&nvconf.CapGraphics == 0 {
				t.Errorf("memory mapper allocation class is unavailable to graphics workloads")
			}
			if version.Major() < 550 {
				if _, ok := abi.controlCmd[nvgpu.NV00FE_CTRL_CMD_SUBMIT_OPERATIONS]; ok {
					t.Error("submit operations is unavailable before the R550 ABI")
				}
				if _, ok := info.ControlInfos[nvgpu.NV00FE_CTRL_CMD_SUBMIT_OPERATIONS]; ok {
					t.Error("submit operations metadata is unavailable before the R550 ABI")
				}
				return
			}
			if handler := abi.controlCmd[nvgpu.NV00FE_CTRL_CMD_SUBMIT_OPERATIONS]; handler.handler == nil || handler.capSet != nvconf.CapGraphics {
				t.Errorf("memory mapper submit operations command has capabilities %v, want graphics only", handler.capSet)
			}
			if commandInfo, ok := info.ControlInfos[nvgpu.NV00FE_CTRL_CMD_SUBMIT_OPERATIONS]; !ok || commandInfo.Name != "NV00FE_CTRL_CMD_SUBMIT_OPERATIONS" {
				t.Errorf("memory mapper submit operations command has ABI metadata %q, present=%t", commandInfo.Name, ok)
			}
		})
	}
}

func TestVGPUGetConfigRejectsDebugBuffer(t *testing.T) {
	for _, params := range []nvgpu.NVA080_CTRL_VGPU_GET_CONFIG_PARAMS{
		{DebugBuffer: 1},
		{DebugBufferSize: 1},
		{DebugBuffer: 1, DebugBufferSize: 1},
	} {
		// A nil frontend verifies rejection happens before any host invocation.
		if _, err := ctrlVGPUGetConfigInvoke(nil, nil, &params); err != linuxerr.EINVAL {
			t.Errorf("debug buffer request returned %v, want EINVAL", err)
		}
	}
}

func TestFilterMIGExecPartitions(t *testing.T) {
	nvp := &nvproxy{
		migCapabilityAssignments: map[string]map[string]struct{}{
			"workload": {
				"capabilities/gpu0/mig/gi3/access":     {},
				"capabilities/gpu0/mig/gi3/ci2/access": {},
				"capabilities/gpu0/mig/gi4/access":     {},
				"capabilities/gpu0/mig/gi4/ci4/access": {},
			},
		},
	}

	params := nvgpu.NVC637_CTRL_EXEC_PARTITIONS_GET_ACTIVE_IDS_PARAMS{
		ExecPartCount: 3,
		ExecPartIDs:   [nvgpu.NVC637_CTRL_MAX_EXEC_PARTITIONS]uint32{2, 4, 7},
	}
	copy(params.ExecPartUUIDs[0].Str[:], "assigned-instance")
	copy(params.ExecPartUUIDs[1].Str[:], "sibling-instance")
	copy(params.ExecPartUUIDs[2].Str[:], "another-sibling")

	if err := nvp.filterMIGExecPartitions("workload", "capabilities/gpu0/mig/gi3", &params); err != nil {
		t.Fatalf("filterMIGExecPartitions() failed: %v", err)
	}
	if params.ExecPartCount != 1 || params.ExecPartIDs[0] != 2 {
		t.Errorf("visible compute instances = %d / %v, want one instance with ID 2", params.ExecPartCount, params.ExecPartIDs)
	}
	if got := strings.TrimRight(string(params.ExecPartUUIDs[0].Str[:]), "\x00"); got != "assigned-instance" {
		t.Errorf("assigned compute instance UUID = %q, want assigned-instance", got)
	}
	for _, hidden := range params.ExecPartUUIDs[1:] {
		if hidden != (nvgpu.NVC637_EXEC_PARTITION_UUID{}) {
			t.Error("unassigned compute instance UUID was exposed")
		}
	}

	if err := nvp.filterMIGExecPartitions("workload", "capabilities/gpu0/mig/gi7", &params); err == nil {
		t.Error("unassigned GPU instance was accepted")
	}
	params.ExecPartCount = nvgpu.NVC637_CTRL_MAX_EXEC_PARTITIONS + 1
	if err := nvp.filterMIGExecPartitions("workload", "capabilities/gpu0/mig/gi3", &params); err == nil {
		t.Error("invalid compute instance count was accepted")
	}
}

func TestMIGPartitionRestoreParams(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class nvgpu.ClassID
	}{
		{name: "GPU instance", class: nvgpu.AMPERE_SMC_PARTITION_REF},
		{name: "compute instance", class: nvgpu.AMPERE_SMC_EXEC_PARTITION_REF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var original []byte
			switch tc.class {
			case nvgpu.AMPERE_SMC_PARTITION_REF:
				params := nvgpu.NVC637_ALLOCATION_PARAMETERS{CapDescriptor: 7, SwizzID: 3}
				original = make([]byte, params.SizeBytes())
				params.MarshalBytes(original)
			case nvgpu.AMPERE_SMC_EXEC_PARTITION_REF:
				params := nvgpu.NVC638_ALLOCATION_PARAMETERS{CapDescriptor: 7, ExecPartitionID: 2}
				original = make([]byte, params.SizeBytes())
				params.MarshalBytes(original)
			}
			obj := &migPartitionObject{
				object: object{class: tc.class},
				params: capturedRmAllocParams{allocParams: original},
			}
			if _, ok := any(obj).(restorableObjectImpl); !ok {
				t.Fatal("MIG partition object does not support checkpoint restore")
			}
			restored, err := obj.restoreParams(23)
			if err != nil {
				t.Fatalf("restoreParams() failed: %v", err)
			}
			switch tc.class {
			case nvgpu.AMPERE_SMC_PARTITION_REF:
				var got, saved nvgpu.NVC637_ALLOCATION_PARAMETERS
				got.UnmarshalBytes(restored.allocParams)
				saved.UnmarshalBytes(original)
				if got.CapDescriptor != 23 || got.SwizzID != 3 || saved.CapDescriptor != 7 {
					t.Errorf("restored = %+v, saved = %+v", got, saved)
				}
			case nvgpu.AMPERE_SMC_EXEC_PARTITION_REF:
				var got, saved nvgpu.NVC638_ALLOCATION_PARAMETERS
				got.UnmarshalBytes(restored.allocParams)
				saved.UnmarshalBytes(original)
				if got.CapDescriptor != 23 || got.ExecPartitionID != 2 || saved.CapDescriptor != 7 {
					t.Errorf("restored = %+v, saved = %+v", got, saved)
				}
			}
		})
	}
}

func TestMIGPartitionRestoreParamsRejectInvalid(t *testing.T) {
	for _, tc := range []struct {
		name   string
		class  nvgpu.ClassID
		params []byte
	}{
		{name: "unknown allocation class", class: nvgpu.NV01_DEVICE_0, params: make([]byte, 16)},
		{name: "short GPU instance parameters", class: nvgpu.AMPERE_SMC_PARTITION_REF, params: make([]byte, 8)},
		{name: "short compute instance parameters", class: nvgpu.AMPERE_SMC_EXEC_PARTITION_REF, params: make([]byte, 8)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := &migPartitionObject{
				object: object{class: tc.class},
				params: capturedRmAllocParams{allocParams: tc.params},
			}
			if _, err := obj.restoreParams(23); err == nil {
				t.Fatal("restoreParams() unexpectedly accepted invalid state")
			}
		})
	}
}

// TestAllSupportedHashesPresent tests that all the supported versions in nvproxy have hash entries
// in this tool's map. If you're here because of failures run:
// `make sudo TARGETS=//tools/gpu:main ARGS="validate_checksum"`and fix mismatches.
func TestAllSupportedHashesPresent(t *testing.T) {
	Init()
	for version, abi := range abis {
		if !abi.supported {
			continue
		}
		if abi.checksums.X86_64 == "" || abi.checksums.ARM64 == "" {
			t.Errorf("unexpected empty value for driver %q", version.String())
		}
	}
}

func TestPublicInstallerUnavailable(t *testing.T) {
	digest := strings.Repeat("a", 64)
	public := NewChecksums(digest, digest)
	noPublicAMD := public
	noPublicAMD.NoPublicX86_64Installer = true
	noPublicARM := public
	noPublicARM.NoPublicARM64Installer = true
	emptyAMD := noPublicAMD
	emptyAMD.X86_64 = ""
	emptyARM := noPublicARM
	emptyARM.ARM64 = ""
	for _, test := range []struct {
		name        string
		checksums   Checksums
		arch        string
		unavailable bool
		wantErr     bool
	}{
		{"public_amd", public, "amd64", false, false},
		{"public_arm", public, "arm64", false, false},
		{"no_driver", NewChecksums(ChecksumNoDriver, ChecksumNoDriver), "amd64", true, false},
		{"unavailable_amd", noPublicAMD, "amd64", true, false},
		{"unavailable_arm", noPublicARM, "arm64", true, false},
		{"only_amd_unavailable", noPublicAMD, "arm64", false, false},
		{"only_arm_unavailable", noPublicARM, "amd64", false, false},
		{"empty_amd", emptyAMD, "amd64", false, true},
		{"empty_arm", emptyARM, "arm64", false, true},
		{"unknown_architecture", noPublicARM, "unknown", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			unavailable, err := test.checksums.PublicInstallerUnavailable(test.arch)
			if got, want := err != nil, test.wantErr; got != want {
				t.Fatalf("PublicInstallerUnavailable error = %v, want error %t", err, want)
			}
			if got, want := unavailable, test.unavailable; got != want {
				t.Errorf("PublicInstallerUnavailable = %t, want %t", got, want)
			}
		})
	}
}

// TestABIStructNamesInSync tests that all the supported ioctls in an ABI version are also mapped
// by GetStructNames.
func TestABIStructNamesInSync(t *testing.T) {
	Init()
	for version, abiEntry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := abiEntry.cons()
			info := abi.getInfo()

			for ioctl := range abi.frontendIoctl {
				if _, ok := info.FrontendInfos[ioctl]; !ok {
					t.Errorf("Frontend ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.frontendIoctl) != len(info.FrontendInfos) {
				t.Errorf("Frontend ioctl count mismatch for version %s: %d != %d", version, len(abi.frontendIoctl), len(info.FrontendInfos))
			}
			for ioctl := range abi.uvmIoctl {
				if _, ok := info.UvmInfos[ioctl]; !ok {
					t.Errorf("UVM ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.uvmIoctl) != len(info.UvmInfos) {
				t.Errorf("UVM ioctl count mismatch for version %s: %d != %d", version, len(abi.uvmIoctl), len(info.UvmInfos))
			}
			for ioctl := range abi.controlCmd {
				if _, ok := info.ControlInfos[ioctl]; !ok {
					t.Errorf("Control command %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.controlCmd) != len(info.ControlInfos) {
				t.Errorf("Control command count mismatch for version %s: %d != %d", version, len(abi.controlCmd), len(info.ControlInfos))
			}
			for ioctl := range abi.allocationClass {
				if _, ok := info.AllocationInfos[ioctl]; !ok {
					t.Errorf("Alloc class %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.allocationClass) != len(info.AllocationInfos) {
				t.Errorf("Alloc class count mismatch for version %s: %d != %d", version, len(abi.allocationClass), len(info.AllocationInfos))
			}
		})
	}
}

// testHandler is a helper function to test an ioctl handler type.
// `handleFn` must call the `Handler`'s `handle` method with the given `Input`.
// `validHandler` must accept `CapCompute` and return 42.
// `validInput` must be a valid input for the handler that enables `CapCompute`.
// `invalidInput` must not enable `CapCompute`.
func testHandler[Handler, Input any](
	t *testing.T,
	handleFn func(Handler, Input) (uintptr, error),
	validHandler Handler,
	validInput, invalidInput Input,
) {
	t.Helper()
	for _, test := range []struct {
		name       string
		handler    Handler
		input      Input
		wantResult uintptr
		wantErr    error
	}{
		{
			name:       "valid",
			handler:    validHandler,
			input:      validInput,
			wantResult: 42,
		},
		{
			name:    "undefined handler",
			wantErr: &errUndefinedHandler,
		},
		{
			name:    "missing capability",
			handler: validHandler,
			input:   invalidInput,
			wantErr: &errMissingCapability,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := handleFn(test.handler, test.input)
			if err != test.wantErr {
				t.Errorf("handle returned err=%v wantErr=%t", err, test.wantErr)
			}
			if got != test.wantResult {
				t.Errorf("handle returned got=%v want=%v", got, test.wantResult)
			}
		})
	}
}

func TestHandlers(t *testing.T) {
	capComputeNVP := &nvproxy{
		capsEnabled: nvconf.CapCompute,
	}
	capComputeState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capComputeNVP},
		},
	}
	capUtilityNVP := &nvproxy{
		capsEnabled: nvconf.CapUtility,
	}
	capUtilityState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capUtilityNVP},
		},
	}
	capCompute := nvconf.CapCompute
	t.Run("frontend", func(t *testing.T) {
		testHandler(
			t,
			func(handler frontendIoctlHandler, fi *frontendIoctlState) (uintptr, error) {
				return handler.handle(fi)
			},
			feHandler(func(*frontendIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			capComputeState,
			capUtilityState,
		)
	})
	t.Run("control command", func(t *testing.T) {
		type controlCmdInput struct {
			fi     *frontendIoctlState
			params *nvgpu.NVOS54_PARAMETERS
		}
		testHandler(
			t,
			func(handler controlCmdHandler, input controlCmdInput) (uintptr, error) {
				return handler.handle(input.fi, input.params)
			},
			ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
				return 42, nil
			}, capCompute),
			controlCmdInput{fi: capComputeState},
			controlCmdInput{fi: capUtilityState},
		)
	})
	t.Run("allocation class", func(t *testing.T) {
		type allocClassInput struct {
			fi          *frontendIoctlState
			ioctlParams *nvgpu.NVOS64_PARAMETERS
			isNVOS64    bool
		}
		testHandler(
			t,
			func(handler allocationClassHandler, input allocClassInput) (uintptr, error) {
				return handler.handle(input.fi, input.ioctlParams, input.isNVOS64)
			},
			allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
				return 42, nil
			}, capCompute),
			allocClassInput{fi: capComputeState},
			allocClassInput{fi: capUtilityState},
		)
	})
	t.Run("uvm", func(t *testing.T) {
		testHandler(
			t,
			func(handler uvmIoctlHandler, ui *uvmIoctlState) (uintptr, error) {
				return handler.handle(ui)
			},
			uvmHandler(func(*uvmIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			&uvmIoctlState{nvp: capComputeNVP},
			&uvmIoctlState{nvp: capUtilityNVP},
		)
	})
}

// TestFilterCapabilities loosely verifies that the seccomp filters have the
// expected number of entries relative to the capabilities that are enabled
// by comparing them against what the ABI handlers would suggest.
// This also acts as a useful reminder to keep the seccomp filters in sync
// with the ABI handers.
func TestFilterCapabilities(t *testing.T) {
	var (
		// Set of frontend ioctls that nvproxy accepts but does not forward to the
		// host.
		nonForwardedFrontendIoctls = map[uint32]struct{}{
			nvgpu.NV_ESC_NUMA_INFO: struct{}{},
		}

		// Set of frontend ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyFrontendIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy accepts but does not forward to the host.
		nonForwardedUVMIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyUVMIoctls = map[uint32]struct{}{
			// UVM_TOOLS_READ_PROCESS_MEMORY is manually invoked by
			// nvproxy when handling reads for UVM memory-mapped data.
			nvgpu.UVM_TOOLS_READ_PROCESS_MEMORY: struct{}{},
			// Similar deal for writing to UVM memory-mapped data.
			nvgpu.UVM_TOOLS_WRITE_PROCESS_MEMORY: struct{}{},
		}
	)

	// Build list of interesting capability sets.
	capSets := []nvconf.DriverCaps{
		0,
		nvconf.ValidCapabilities,
		nvconf.SupportedDriverCaps,
		nvconf.DefaultDriverCaps,
	}
	for _, capName := range strings.Split(nvconf.ValidCapabilities.String(), ",") {
		individualCap, _, err := nvconf.DriverCapsFromString(capName)
		if err != nil {
			t.Fatalf("nvconf.DriverCapsFromString(%q) failed: %v", capName, err)
		}
		capSets = append(capSets, individualCap)
	}
	capSets = append(capSets, nvconf.PopularCapabilitySets()...)

	// Build all the ABIs.
	Init()
	allAbis := make(map[string]*driverABI, len(abis))
	for version, abiEntry := range abis {
		allAbis[version.String()] = abiEntry.cons()
	}

	// Check that the filters are correct for each capability set.
	// Dedupe the capability sets to avoid redundant tests.
	tried := make(map[nvconf.DriverCaps]struct{}, len(capSets))
	for _, caps := range capSets {
		if _, ok := tried[caps]; ok {
			continue
		}
		tried[caps] = struct{}{}
		testName := caps.String()
		if testName == "" {
			testName = "no_capabilities"
		}
		t.Run(testName, func(t *testing.T) {
			frontendIoctls := map[uint32]struct{}{}
			uvmIoctls := map[uint32]struct{}{}
			if caps != 0 {
				for frontendIoctl := range nvproxyOnlyFrontendIoctls {
					frontendIoctls[frontendIoctl] = struct{}{}
				}
				for uvmIoctl := range nvproxyOnlyUVMIoctls {
					uvmIoctls[uvmIoctl] = struct{}{}
				}
				for _, abi := range allAbis {
					for ioctl, feHandler := range abi.frontendIoctl {
						if _, nonForwarded := nonForwardedFrontendIoctls[ioctl]; nonForwarded {
							continue
						}
						if feHandler.capSet&caps != 0 {
							frontendIoctls[ioctl] = struct{}{}
						}
					}
					for ioctl, uvmHandler := range abi.uvmIoctl {
						if _, nonForwarded := nonForwardedUVMIoctls[ioctl]; nonForwarded {
							continue
						}
						if uvmHandler.capSet&caps != 0 {
							uvmIoctls[ioctl] = struct{}{}
						}
					}
				}
			}
			wantFrontendIoctls := len(frontendIoctls)
			if gotFrontendIoctls := len(frontendIoctlFilters(caps)); gotFrontendIoctls != wantFrontendIoctls {
				t.Errorf("frontendIoctlFilters(%q) returned %d frontend ioctls, expected %d", caps.String(), gotFrontendIoctls, wantFrontendIoctls)
			}
			wantUvmIoctls := len(uvmIoctls)
			if gotUvmIoctls := len(uvmIoctlFilters(caps)); gotUvmIoctls != wantUvmIoctls {
				t.Errorf("uvmIoctlFilters(%q) returned %d UVM ioctls, expected %d", caps.String(), gotUvmIoctls, wantUvmIoctls)
			}
			if t.Failed() {
				return
			}
			// Check that the total adds up too.
			ioctlRules := Filters(caps).Get(unix.SYS_IOCTL)
			if ioctlRules == nil {
				t.Fatalf("Filters(%q) returned no SYS_IOCTL rules", caps.String())
			}
			ioctlOr, isOr := ioctlRules.(seccomp.Or)
			if !isOr {
				t.Fatalf("Filters(%q) returned a non-Or rule for SYS_IOCTL: %v (type: %T)", caps.String(), ioctlRules, ioctlRules)
			}
			wantTotalIoctls := wantFrontendIoctls + wantUvmIoctls
			if gotTotalIoctls := len(ioctlOr); gotTotalIoctls != wantTotalIoctls {
				t.Errorf("Filters(%q) returned %d total ioctl rules, expected %d", caps.String(), gotTotalIoctls, wantTotalIoctls)
			}
		})
	}
}
