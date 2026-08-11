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
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadMIGCapabilities(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"gpu0/mig/gi1/access":     "DeviceFileMinor: 11\nDeviceFileMode: 256\nDeviceFileModify: 1\n",
		"gpu0/mig/gi1/ci2/access": "DeviceFileMinor: 12\nDeviceFileMode: 292\nDeviceFileModify: 1\n",
		"mig/config":              "DeviceFileMinor: 1\nDeviceFileMode: 256\n",
		"fabric-imex-mgmt":        "DeviceFileMinor: 2\nDeviceFileMode: 256\n",
	}
	for name, contents := range files {
		filePath := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filePath, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := readMIGCapabilities(root)
	if err != nil {
		t.Fatalf("readMIGCapabilities() failed: %v", err)
	}
	want := []MIGCapability{
		{Path: "capabilities/gpu0/mig/gi1/access", Minor: 11, Mode: 256},
		{Path: "capabilities/gpu0/mig/gi1/ci2/access", Minor: 12, Mode: 292},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readMIGCapabilities() = %+v, want %+v", got, want)
	}
}

func TestReadMIGCapabilitiesInvalid(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contents string
	}{
		{name: "missing minor", contents: "DeviceFileMode: 256\n"},
		{name: "missing mode", contents: "DeviceFileMinor: 11\n"},
		{name: "overflow minor", contents: "DeviceFileMinor: 4294967296\nDeviceFileMode: 256\n"},
		{name: "overflow mode", contents: "DeviceFileMinor: 11\nDeviceFileMode: 4294967296\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			filePath := filepath.Join(root, "gpu0/mig/gi1/access")
			if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filePath, []byte(tc.contents), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := readMIGCapabilities(root); err == nil {
				t.Errorf("readMIGCapabilities() unexpectedly succeeded")
			}
		})
	}
}

func TestSelectMIGCapabilities(t *testing.T) {
	capabilities := []MIGCapability{
		{Path: "capabilities/gpu0/mig/gi1/access", Minor: 11, Mode: 0o400},
		{Path: "capabilities/gpu0/mig/gi1/ci0/access", Minor: 12, Mode: 0o444},
		{Path: "capabilities/gpu0/mig/gi2/access", Minor: 21, Mode: 0o400},
		{Path: "capabilities/gpu0/mig/gi2/ci0/access", Minor: 22, Mode: 0o444},
	}
	for _, tc := range []struct {
		name    string
		output  string
		want    []MIGCapability
		wantErr bool
	}{
		{
			name: "select assigned GPU and compute instance",
			output: "/dev/nvidiactl\n" +
				"/proc/driver/nvidia/capabilities/gpu0/mig/gi1/access\n" +
				"/proc/driver/nvidia/capabilities/gpu0/mig/gi1/ci0/access\n" +
				"/dev/nvidia-caps/nvidia-cap11\n/dev/nvidia-caps/nvidia-cap12\n",
			want: capabilities[:2],
		},
		{
			name:    "capability device without procfs entry",
			output:  "/dev/nvidia-caps/nvidia-cap11\n",
			wantErr: true,
		},
		{
			name:    "procfs entry without capability device",
			output:  "/proc/driver/nvidia/capabilities/gpu0/mig/gi1/access\n",
			wantErr: true,
		},
		{
			name:    "malformed capability device",
			output:  "/dev/nvidia-caps/nvidia-cap011\n",
			wantErr: true,
		},
		{
			name:    "no selected MIG devices",
			output:  "/dev/nvidiactl\n/dev/nvidia0\n",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectMIGCapabilities(capabilities, []byte(tc.output))
			if (err != nil) != tc.wantErr {
				t.Fatalf("selectMIGCapabilities() error = %v, wantErr %t", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("selectMIGCapabilities() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
