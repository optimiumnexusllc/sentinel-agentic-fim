// Copyright (c) Optimium Nexus LLC. All rights reserved.

package main

import "crypto/x509"

func certPool(pem []byte) *x509.CertPool {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(pem)
	return p
}
