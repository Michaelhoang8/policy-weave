package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Michaelhoang8/policy-weave/internal/engine"
)

func walk(decoder *json.Decoder, depth int) error {
	if depth > 48 {
		return errors.New("JSON nesting exceeds profile")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, nested := token.(json.Delim)
	if !nested {
		return nil
	}
	switch delimiter {
	case '{':
		keys := map[string]bool{}
		for decoder.More() {
			token, err = decoder.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok || keys[key] {
				return errors.New("duplicate JSON key")
			}
			keys[key] = true
			if err = walk(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err = walk(decoder, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	_, err = decoder.Token()
	return err
}

func run() error {
	payload, err := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024+1))
	if err != nil {
		return err
	}
	if len(payload) > 2*1024*1024 {
		return errors.New("input exceeds 2 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err = walk(decoder, 0); err != nil {
		return err
	}
	if _, err = decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	decoder = json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var input map[string]any
	if err = decoder.Decode(&input); err != nil || input == nil {
		return errors.New("input object required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	policy, err := engine.New(ctx)
	if err != nil {
		return err
	}
	result, err := policy.Evaluate(ctx, input)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
