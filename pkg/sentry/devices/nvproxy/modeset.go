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

package nvproxy

import (
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// modesetDevice implements /dev/nvidia-modeset for virtual X11 presentation.
// NVIDIA's Vulkan driver needs to open this device to enable its X11 surface
// path, but its privileged modeset ioctls already fail with EPERM in an
// unprivileged native container. Never forward those ioctls to the host.
//
// +stateify savable
type modesetDevice struct {
	nvp *nvproxy
}

// Open implements vfs.Device.Open.
func (dev *modesetDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &modesetFD{dev: dev}
	var err error
	fd.hostFD, fd.containerName, err = openHostDevFile(ctx, "nvidia-modeset", dev.nvp.useDevGofer, opts.Flags)
	if err != nil {
		return nil, err
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	return &fd.vfsfd, nil
}

// modesetFD exposes only successful device opens, not host modesetting.
//
// +stateify savable
type modesetFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	dev           *modesetDevice
	containerName string
	hostFD        int32
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *modesetFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	return 0, linuxerr.EPERM
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *modesetFD) Release(ctx context.Context) {
	unix.Close(int(fd.hostFD))
}
