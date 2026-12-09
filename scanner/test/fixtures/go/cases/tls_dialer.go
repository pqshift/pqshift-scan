package netx

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

func NewDialer() *tls.Dialer {
	return &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			CurvePreferences: []tls.CurveID{tls.CurveID(29), tls.CurveID(23)}, // pqshift:expect go.tls.curve-preferences-classical
		},
	}
}

func Connect(ctx context.Context, addr string) (net.Conn, error) {
	return NewDialer().DialContext(ctx, "tcp", addr)
}
