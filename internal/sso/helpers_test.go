package sso

import (
	"crypto/x509"
	"net/http/httptest"
	"strconv"
)

func poolOf(srv *httptest.Server) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	return p
}

func itoa(i int) string { return strconv.Itoa(i) }
