// SPDX-License-Identifier: MIT
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	_ "github.com/golang-auth/go-gssapi-c"
	"github.com/golang-auth/go-gssapi/v3"
)

var provider string = "github.com/golang-auth/go-gssapi-c"
var gss = gssapi.MustNewProvider(provider)

func main() {
	port := flag.Int("port", 8443, "HTTPS port to listen on")
	keytab := flag.String("keytab", "server.keytab", "Path to the Kerberos keytab")
	spn := flag.String("spn", "HTTP/server.example.com@REALM.COM", "Service Principal Name")
	certFile := flag.String("cert", "server.crt", "Path to HTTPS certificate")
	keyFile := flag.String("key", "server.key", "Path to HTTPS private key")
	flag.Parse()

	// 1. Load the Keytab into the environment
	// The underlying GSSAPI C-library usually looks for this environment variable.
	os.Setenv("KRB5_KTNAME", *keytab)

	// 2. (Optional) Acquire Credential for the specific SPN
	// This ensures the server starts only if it can actually use the keytab.
	name, err := gss.ImportName(*spn, gssapi.GSS_NT_USER_NAME)
	if err != nil {
		log.Fatalf("Failed to create SPN name: %v", err)
	}
	defer name.Release()

	q, _, err := name.Display()
	println("%s", q)

	// Test acquiring credentials to verify keytab/SPN validity
	creds, err := gss.AcquireCredential(name, []gssapi.GssMech{gssapi.GSS_MECH_SPNEGO}, gssapi.CredUsageAcceptOnly, &gssapi.GssLifetime{
		Status: gssapi.GssLifetimeIndefinite,
	},
	)
	if err != nil {
		log.Fatalf("Failed to acquire credentials from keytab: %v", err)
	}
	creds.Release()

	http.HandleFunc("/", negotiateHandler)

	fmt.Printf("HTTPS GSSAPI Server listening on :%d (SPN: %s)\n", *port, *spn)

	// 3. Start HTTPS Server
	err = http.ListenAndServeTLS(fmt.Sprintf(":%d", *port), *certFile, *keyFile, nil)
	if err != nil {
		log.Fatal("ListenAndServeTLS: ", err)
	}
}

func negotiateHandler(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")

	if authHeader == "" {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || parts[0] != "Negotiate" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	inToken, _ := base64.StdEncoding.DecodeString(parts[1])

	// AcceptSecContext will now use the credentials provided by the keytab
	// defined in KRB5_KTNAME environment variable.
	secctx, err := gss.AcceptSecContext()
	if err != nil {
		log.Printf("GSSAPI Error: %v", err)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	defer secctx.Delete()

	outToken, info, err := secctx.Continue(inToken)
	if len(outToken) > 0 {
		w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(outToken))
	}

	if err != nil {
		log.Printf("Handshake Failed: %v", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	if !secctx.ContinueNeeded() {
		clientName, _, _ := info.InitiatorName.Display()
		fmt.Fprintf(w, "Secure Hello, %s!", clientName)
	}
}
