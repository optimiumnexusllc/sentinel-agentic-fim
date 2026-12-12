// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import "os"

// replaceContent rewrites the file in place: its security descriptor
// (owner, ACL, audit SACL) and alternate streams are kept.
func replaceContent(p string, data []byte, mode os.FileMode, old os.FileInfo, existed bool) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
