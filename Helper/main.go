// Command sealwax-secrets reads secrets from 1Password for the Sealwax app.
//
// 1Password's own `op` takes the service account token only from an environment variable, which every program of the
// same user can read. This one takes it from a pipe, and the app sends it only after checking this program's signature.
package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	onepassword "github.com/1password/onepassword-sdk-go"
)

type request struct {
	Token      string   `json:"token"`
	References []string `json:"references"`
}

// Secrets are in the order of the references, and Base64 in JSON because Go writes bytes that way.
type response struct {
	Secrets [][]byte `json:"secrets,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func main() {
	var asked request
	var answer response
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err == nil {
		err = json.Unmarshal(input, &asked)
	}
	if err == nil {
		answer.Secrets, err = read(asked)
	}
	if err != nil {
		answer = response{Error: err.Error()}
		if asked.Token != "" {
			answer.Error = strings.ReplaceAll(answer.Error, asked.Token, "<token>")
		}
	}
	if json.NewEncoder(os.Stdout).Encode(answer) != nil {
		os.Exit(1)
	}
}

func read(asked request) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	client, err := onepassword.NewClient(ctx,
		onepassword.WithServiceAccountToken(asked.Token),
		onepassword.WithIntegrationInfo("Sealwax", "v1.0.0"))
	if err != nil {
		return nil, err
	}
	secrets := make([][]byte, 0, len(asked.References))
	for _, reference := range asked.References {
		secret, err := client.Secrets().Resolve(ctx, reference)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, []byte(secret))
	}
	return secrets, nil
}
