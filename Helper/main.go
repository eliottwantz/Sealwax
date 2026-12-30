// Command sealwax-secrets reads secrets from 1Password for the Sealwax app.
//
// 1Password's own `op` takes the service account token only from an environment variable, which every program of the
// same user can read. This one takes it from a pipe, and the app sends it only after checking this program's signature.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	// From here on 1Password's messages could quote a secret, so none of them is passed on.
	answers, err := client.Secrets().ResolveAll(ctx, asked.References)
	if err != nil {
		return nil, problem(ctx, err)
	}
	secrets := make([][]byte, 0, len(asked.References))
	for _, reference := range asked.References {
		answer, found := answers.IndividualResponses[reference]
		switch {
		case found && answer.Error != nil:
			return nil, fmt.Errorf("%s for %s", answer.Error.Type, reference)
		case !found || answer.Content == nil:
			return nil, fmt.Errorf("no answer for %s", reference)
		}
		secrets = append(secrets, []byte(answer.Content.Secret))
	}
	return secrets, nil
}

func problem(ctx context.Context, err error) error {
	var limited *onepassword.RateLimitExceededError
	var expired *onepassword.AuthExpiredError
	switch {
	case ctx.Err() != nil:
		return errors.New("it took too long")
	case errors.As(err, &limited):
		return errors.New("too many requests, try again later")
	case errors.As(err, &expired):
		return errors.New("the token isn't valid anymore")
	default:
		return errors.New("the request to 1Password failed")
	}
}
