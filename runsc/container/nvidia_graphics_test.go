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

package container

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNvproxyEnsureVulkanICDCopiesHostManifest(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.Mkdir(rootfs, 0755); err != nil {
		t.Fatal(err)
	}
	hostManifest := filepath.Join(dir, "nvidia_icd.json")
	want := []byte(`{"ICD":{"library_path":"libGLX_nvidia.so.0"}}`)
	if err := os.WriteFile(hostManifest, want, 0644); err != nil {
		t.Fatal(err)
	}
	if err := nvproxyEnsureVulkanICD(rootfs, hostManifest); err != nil {
		t.Fatalf("nvproxyEnsureVulkanICD() failed: %v", err)
	}
	path := filepath.Join(rootfs, "etc", "vulkan", "icd.d", "nvidia_icd.json")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read installed manifest: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("manifest contents: got %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0444 {
		t.Fatalf("manifest permissions: got %#o, want 0444", got)
	}
}

func TestNvproxyEnsureVulkanICDPreservesExistingManifest(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	manifest := filepath.Join(rootfs, "etc", "vulkan", "icd.d", "nvidia_icd.json")
	if err := os.MkdirAll(filepath.Dir(manifest), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte("image-manifest"), 0644); err != nil {
		t.Fatal(err)
	}
	hostManifest := filepath.Join(dir, "host.json")
	if err := os.WriteFile(hostManifest, []byte("host-manifest"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := nvproxyEnsureVulkanICD(rootfs, hostManifest); err != nil {
		t.Fatalf("nvproxyEnsureVulkanICD() failed: %v", err)
	}
	got, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "image-manifest" {
		t.Fatalf("existing manifest was overwritten: %q", got)
	}
}

func TestNvproxyEnsureEGLVendorCopiesHostManifest(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.Mkdir(rootfs, 0755); err != nil {
		t.Fatal(err)
	}
	hostManifest := filepath.Join(dir, "10_nvidia.json")
	want := []byte(`{"ICD":{"library_path":"libEGL_nvidia.so.0"}}`)
	if err := os.WriteFile(hostManifest, want, 0644); err != nil {
		t.Fatal(err)
	}
	if err := nvproxyEnsureEGLVendor(rootfs, hostManifest); err != nil {
		t.Fatalf("nvproxyEnsureEGLVendor() failed: %v", err)
	}
	manifest := filepath.Join(rootfs, "usr", "share", "glvnd", "egl_vendor.d", "10_nvidia.json")
	got, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatalf("read installed EGL vendor manifest: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("EGL vendor manifest contents: got %q, want %q", got, want)
	}
	info, err := os.Stat(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0444 {
		t.Fatalf("EGL vendor manifest permissions: got %#o, want 0444", got)
	}
}

func TestNvproxyEnsureEGLVendorPreservesExistingManifest(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	manifest := filepath.Join(rootfs, "usr", "share", "glvnd", "egl_vendor.d", "10_nvidia.json")
	if err := os.MkdirAll(filepath.Dir(manifest), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte("image-manifest"), 0644); err != nil {
		t.Fatal(err)
	}
	hostManifest := filepath.Join(dir, "host.json")
	if err := os.WriteFile(hostManifest, []byte("host-manifest"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := nvproxyEnsureEGLVendor(rootfs, hostManifest); err != nil {
		t.Fatalf("nvproxyEnsureEGLVendor() failed: %v", err)
	}
	got, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "image-manifest" {
		t.Fatalf("existing EGL vendor manifest was overwritten: %q", got)
	}
}

func TestNvproxyEnsureVulkanICDIgnoresMissingHostManifest(t *testing.T) {
	rootfs := t.TempDir()
	if err := nvproxyEnsureVulkanICD(rootfs, filepath.Join(rootfs, "missing.json")); err != nil {
		t.Fatalf("nvproxyEnsureVulkanICD() failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rootfs, "etc")); !os.IsNotExist(err) {
		t.Fatalf("unexpected container modification: %v", err)
	}
}

func TestNvproxyEnsureVulkanICDRejectsEscapingSymlink(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	outside := filepath.Join(dir, "outside")
	if err := os.Mkdir(rootfs, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootfs, "etc")); err != nil {
		t.Fatal(err)
	}
	hostManifest := filepath.Join(dir, "host.json")
	if err := os.WriteFile(hostManifest, []byte("host-manifest"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := nvproxyEnsureVulkanICD(rootfs, hostManifest); err == nil {
		t.Fatal("nvproxyEnsureVulkanICD() unexpectedly followed an escaping symlink")
	}
	if _, err := os.Stat(filepath.Join(outside, "vulkan")); !os.IsNotExist(err) {
		t.Fatalf("modified a directory outside the container root: %v", err)
	}
}
