// Copyright 2026 The gVisor Authors.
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

package nvconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/log"
)

// HostSettings contains properties of the host Nvidia driver that must be
// observed before filter installation, or entering a chroot or pivot_root.
type HostSettings struct {
	// ProcDriverNvidiaParams is the contents of /proc/driver/nvidia/params.
	ProcDriverNvidiaParams string

	// If HaveFabricIMEXManagement is true, FabricIMEXManagementDevMinor is the
	// device minor number advertised in
	// /proc/driver/nvidia/capabilities/fabric-imex-mgmt.
	HaveFabricIMEXManagement     bool
	FabricIMEXManagementDevMinor uint32

	// If HaveMNCCManagement is true, MNCCManagementDevMinor is the device minor
	// number advertised in /proc/driver/nvidia/capabilities/mncc-mgmt.
	HaveMNCCManagement     bool
	MNCCManagementDevMinor uint32

	// MIGCapabilities contains the host procfs entries that describe access
	// to GPU and compute instances when MIG is enabled.
	MIGCapabilities []MIGCapability
}

// MIGCapability describes a MIG access capability advertised by the NVIDIA
// driver under /proc/driver/nvidia/capabilities.
type MIGCapability struct {
	// Path is relative to /proc/driver/nvidia.
	Path string `json:"path"`

	// Minor and Mode are the capability's DeviceFileMinor and DeviceFileMode.
	Minor uint32 `json:"minor"`
	Mode  uint32 `json:"mode"`
}

// HostSettingsOptions holds arguments to GetHostSettings.
type HostSettingsOptions struct {
	// If WantFabricIMEXManagement is true, ensure that
	// HaveFabricIMEXManagement and FabricIMEXManagementDevMinor are set in the
	// returned HostSettings.
	WantFabricIMEXManagement bool

	// WantMIGCapabilities requests the procfs metadata needed to access MIG
	// GPU and compute instances.
	WantMIGCapabilities bool

	// MIGVisibleDevices contains the validated NVIDIA_VISIBLE_DEVICES value
	// for legacy hook-based injection. When set, use nvidia-container-cli to
	// restrict the returned capabilities to exactly those selected devices.
	MIGVisibleDevices string
}

// GetHostSettings returns HostSettings.
func GetHostSettings(opts HostSettingsOptions) (*HostSettings, error) {
	settings := &HostSettings{}

	params, err := os.ReadFile("/proc/driver/nvidia/params")
	if err != nil {
		return nil, fmt.Errorf("failed to read /proc/driver/nvidia/params: %w", err)
	}
	settings.ProcDriverNvidiaParams = string(params)

	if opts.WantFabricIMEXManagement {
		fabricImexMgmt, err := os.ReadFile("/proc/driver/nvidia/capabilities/fabric-imex-mgmt")
		if err != nil {
			return nil, fmt.Errorf("failed to read /proc/driver/nvidia/capabilities/fabric-imex-mgmt: %w", err)
		}
		minorRe := regexp.MustCompile(`DeviceFileMinor: (\d+)`)
		m := minorRe.FindSubmatch(fabricImexMgmt)
		if m == nil {
			return nil, fmt.Errorf("failed to find DeviceFileMinor in /proc/driver/nvidia/capabilities/fabric-imex-mgmt")
		}
		minor, err := strconv.ParseUint(string(m[1]), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("failed to parse DeviceFileMinor %s: %w", string(m[1]), err)
		}
		settings.HaveFabricIMEXManagement = true
		settings.FabricIMEXManagementDevMinor = uint32(minor)

		if mnccMgmt, err := os.ReadFile("/proc/driver/nvidia/capabilities/mncc-mgmt"); err == nil {
			m := minorRe.FindSubmatch(mnccMgmt)
			if m == nil {
				return nil, fmt.Errorf("failed to find DeviceFileMinor in /proc/driver/nvidia/capabilities/mncc-mgmt")
			}
			mnccMinor, err := strconv.ParseUint(string(m[1]), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("failed to parse DeviceFileMinor %s: %w", string(m[1]), err)
			}
			settings.HaveMNCCManagement = true
			settings.MNCCManagementDevMinor = uint32(mnccMinor)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("failed to read /proc/driver/nvidia/capabilities/mncc-mgmt: %w", err)
		}
	}
	if opts.WantMIGCapabilities {
		settings.MIGCapabilities, err = readMIGCapabilities("/proc/driver/nvidia/capabilities")
		if err != nil {
			return nil, fmt.Errorf("failed to read NVIDIA MIG capabilities: %w", err)
		}
		if opts.MIGVisibleDevices != "" {
			selected, err := exec.Command("nvidia-container-cli", "list", "--device="+opts.MIGVisibleDevices).Output()
			if err != nil {
				return nil, fmt.Errorf("failed to enumerate selected NVIDIA MIG devices %q: %w", opts.MIGVisibleDevices, err)
			}
			settings.MIGCapabilities, err = selectMIGCapabilities(settings.MIGCapabilities, selected)
			if err != nil {
				return nil, fmt.Errorf("failed to restrict NVIDIA MIG capabilities to devices %q: %w", opts.MIGVisibleDevices, err)
			}
		}
	}

	return settings, nil
}

func readMIGCapabilities(capabilitiesPath string) ([]MIGCapability, error) {
	var capabilities []MIGCapability
	minorRegex := regexp.MustCompile(`(?m)^DeviceFileMinor:\s*(\d+)\s*$`)
	modeRegex := regexp.MustCompile(`(?m)^DeviceFileMode:\s*(\d+)\s*$`)
	err := filepath.WalkDir(capabilitiesPath, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || entry.Name() != "access" {
			return nil
		}
		relativePath, err := filepath.Rel(capabilitiesPath, filePath)
		if err != nil {
			return err
		}
		relativePath = filepath.ToSlash(relativePath)
		if !strings.HasPrefix(relativePath, "gpu") || !strings.Contains(relativePath, "/mig/") {
			return nil
		}
		contents, err := os.ReadFile(filePath)
		if err != nil {
			return fmt.Errorf("reading %s: %w", filePath, err)
		}
		minorMatch := minorRegex.FindSubmatch(contents)
		modeMatch := modeRegex.FindSubmatch(contents)
		if minorMatch == nil || modeMatch == nil {
			return fmt.Errorf("missing DeviceFileMinor or DeviceFileMode in %s", filePath)
		}
		minor, err := strconv.ParseUint(string(minorMatch[1]), 10, 32)
		if err != nil {
			return fmt.Errorf("invalid DeviceFileMinor in %s: %w", filePath, err)
		}
		mode, err := strconv.ParseUint(string(modeMatch[1]), 10, 32)
		if err != nil {
			return fmt.Errorf("invalid DeviceFileMode in %s: %w", filePath, err)
		}
		capabilities = append(capabilities, MIGCapability{
			Path:  "capabilities/" + relativePath,
			Minor: uint32(minor),
			Mode:  uint32(mode),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return capabilities, nil
}

func selectMIGCapabilities(capabilities []MIGCapability, selectedDevices []byte) ([]MIGCapability, error) {
	selectedPaths := make(map[string]struct{})
	selectedMinors := make(map[uint32]struct{})
	for _, line := range strings.Split(string(selectedDevices), "\n") {
		if path, ok := strings.CutPrefix(line, "/proc/driver/nvidia/"); ok {
			selectedPaths[path] = struct{}{}
			continue
		}
		minorText, ok := strings.CutPrefix(line, "/dev/nvidia-caps/nvidia-cap")
		if !ok {
			continue
		}
		minor, err := strconv.ParseUint(minorText, 10, 32)
		if err != nil || strconv.FormatUint(minor, 10) != minorText {
			return nil, fmt.Errorf("invalid NVIDIA capability device %q", line)
		}
		selectedMinors[uint32(minor)] = struct{}{}
	}

	filtered := make([]MIGCapability, 0, len(capabilities))
	for _, capability := range capabilities {
		_, pathSelected := selectedPaths[capability.Path]
		_, minorSelected := selectedMinors[capability.Minor]
		if pathSelected != minorSelected {
			return nil, fmt.Errorf("incomplete NVIDIA MIG capability selection for %q (minor %d)", capability.Path, capability.Minor)
		}
		if pathSelected {
			filtered = append(filtered, capability)
		}
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("selected NVIDIA devices expose no MIG instance capabilities")
	}
	return filtered, nil
}

// IMEXChannelCount returns the number of IMEX channels indicated by
// /proc/driver/nvidia/params. See description of NVreg_ImexChannelCount in the
// Nvidia GPU driver's kernel-open/nvidia/nv-reg.h.
func (s *HostSettings) IMEXChannelCount() uint32 {
	m := regexp.MustCompile(`ImexChannelCount: (\d+)`).FindStringSubmatch(s.ProcDriverNvidiaParams)
	if m == nil {
		return 0
	}
	imexChannelCount, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		log.Warningf("Failed to parse ImexChannelCount %s: %v", m[1], err)
		return 0
	}
	return uint32(imexChannelCount)
}
