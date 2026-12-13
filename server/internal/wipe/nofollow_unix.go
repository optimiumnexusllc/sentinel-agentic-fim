//go:build unix

package wipe

import "syscall"

// a path swapped for a symbolic link between the walk and the open must not
// redirect the overwrite to another file
const oNoFollow = syscall.O_NOFOLLOW
