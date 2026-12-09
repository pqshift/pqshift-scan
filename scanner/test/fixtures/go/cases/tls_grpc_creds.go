package rpc

import (
	"crypto/tls"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func Dial(target string) (*grpc.ClientConn, error) {
	creds := credentials.NewTLS(&tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256}, // pqshift:expect go.tls.curve-preferences-classical
	})
	return grpc.NewClient(target, grpc.WithTransportCredentials(creds))
}
