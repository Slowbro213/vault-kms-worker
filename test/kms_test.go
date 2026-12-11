package test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/wrappers/awskms/v2"
)

type env struct {
	endpoint, accessKey, secretKey, keyID, region string
	// edgeFiltered is set when the endpoint sits behind the Cloudflare WAF rule, which answers
	// malformed or foreign-key requests with 403 before they reach the Worker.
	edgeFiltered bool
}

func loadEnv(t *testing.T) env {
	t.Helper()
	e := env{
		endpoint:  os.Getenv("KMS_ENDPOINT"),
		accessKey: os.Getenv("KMS_ACCESS_KEY_ID"),
		secretKey: os.Getenv("KMS_SECRET_ACCESS_KEY"),
		keyID:     os.Getenv("KMS_KEY_ID"),
		region:    os.Getenv("KMS_REGION"),

		edgeFiltered: os.Getenv("KMS_EDGE_FILTERED") == "1",
	}
	if e.endpoint == "" || e.accessKey == "" || e.secretKey == "" || e.keyID == "" || e.region == "" {
		t.Skip("KMS_ENDPOINT, KMS_ACCESS_KEY_ID, KMS_SECRET_ACCESS_KEY, KMS_KEY_ID and KMS_REGION must be set")
	}
	return e
}

func (e env) client(accessKey, secretKey string) *kms.Client {
	return kms.New(kms.Options{
		Region:       e.region,
		BaseEndpoint: aws.String(e.endpoint),
		Credentials:  credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		Retryer:      aws.NopRetryer{},
	})
}

func (e env) arn() string {
	return "arn:aws:kms:" + e.region + ":000000000000:key/" + e.keyID
}

func (e env) edgeBlocked(status int) bool {
	return e.edgeFiltered && status == http.StatusForbidden
}

func httpStatus(err error) int {
	var resErr *smithyhttp.ResponseError
	if errors.As(err, &resErr) {
		return resErr.HTTPStatusCode()
	}
	return 0
}

func errorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

func TestVaultSealWrapperRoundTrip(t *testing.T) {
	e := loadEnv(t)
	ctx := context.Background()
	t.Setenv("AWS_ACCESS_KEY_ID", e.accessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", e.secretKey)

	w := awskms.NewWrapper()
	if _, err := w.SetConfig(ctx,
		awskms.WithRegion(e.region),
		awskms.WithEndpoint(e.endpoint),
		wrapping.WithKeyId(e.keyID),
	); err != nil {
		t.Fatalf("SetConfig (DescribeKey): %v", err)
	}
	if got, _ := w.KeyId(ctx); got != e.keyID && got != e.arn() {
		t.Fatalf("KeyId after DescribeKey = %q, want %q or %q", got, e.keyID, e.arn())
	}

	secret := make([]byte, 32)
	rand.Read(secret)
	blob, err := w.Encrypt(ctx, secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if blob.KeyInfo.KeyId != e.arn() {
		t.Fatalf("Encrypt KeyId = %q, want %q", blob.KeyInfo.KeyId, e.arn())
	}
	got, err := w.Decrypt(ctx, blob)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("Decrypt returned different plaintext")
	}

	blob.KeyInfo.WrappedKey[len(blob.KeyInfo.WrappedKey)-1] ^= 1
	if _, err := w.Decrypt(ctx, blob); err == nil {
		t.Fatal("Decrypt of tampered wrapped key succeeded")
	}
}

func TestKmsSemantics(t *testing.T) {
	e := loadEnv(t)
	ctx := context.Background()
	c := e.client(e.accessKey, e.secretKey)

	out, err := c.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             aws.String(e.keyID),
		Plaintext:         []byte("hello"),
		EncryptionContext: map[string]string{"purpose": "test", "a": "b"},
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	dec, err := c.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob:    out.CiphertextBlob,
		KeyId:             aws.String(e.arn()),
		EncryptionContext: map[string]string{"a": "b", "purpose": "test"},
	})
	if err != nil || string(dec.Plaintext) != "hello" {
		t.Fatalf("Decrypt with matching context: %v", err)
	}

	cases := []struct {
		name string
		call func() error
		want string
		edge bool // rejected by the WAF rule when edgeFiltered
	}{
		{"wrong context", func() error {
			_, err := c.Decrypt(ctx, &kms.DecryptInput{
				CiphertextBlob:    out.CiphertextBlob,
				EncryptionContext: map[string]string{"purpose": "other", "a": "b"},
			})
			return err
		}, "InvalidCiphertextException", false},
		{"missing context", func() error {
			_, err := c.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: out.CiphertextBlob})
			return err
		}, "InvalidCiphertextException", false},
		{"wrong key on decrypt", func() error {
			_, err := c.Decrypt(ctx, &kms.DecryptInput{
				CiphertextBlob: out.CiphertextBlob,
				KeyId:          aws.String("00000000-0000-0000-0000-000000000000"),
			})
			return err
		}, "IncorrectKeyException", false},
		{"unknown key on describe", func() error {
			_, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String("alias/nope")})
			return err
		}, "NotFoundException", false},
		{"unknown key on encrypt", func() error {
			_, err := c.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String("nope"), Plaintext: []byte("x")})
			return err
		}, "NotFoundException", false},
		{"oversized plaintext", func() error {
			_, err := c.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(e.keyID), Plaintext: make([]byte, 4097)})
			return err
		}, "ValidationException", false},
		{"unsupported operation", func() error {
			_, err := c.ListKeys(ctx, &kms.ListKeysInput{})
			return err
		}, "UnknownOperationException", true},
		{"wrong secret key", func() error {
			_, err := e.client(e.accessKey, e.secretKey+"x").DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(e.keyID)})
			return err
		}, "InvalidSignatureException", false},
		{"unknown access key", func() error {
			_, err := e.client("AKIAUNKNOWN000000000", e.secretKey).DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(e.keyID)})
			return err
		}, "UnrecognizedClientException", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if tc.edge && e.edgeBlocked(httpStatus(err)) {
				return
			}
			if got := errorCode(err); got != tc.want {
				t.Fatalf("error code = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSignatureEnforcement(t *testing.T) {
	e := loadEnv(t)
	signer := v4.NewSigner()
	creds := aws.Credentials{AccessKeyID: e.accessKey, SecretAccessKey: e.secretKey}
	describe := `{"KeyId":"` + e.keyID + `"}`

	send := func(t *testing.T, body string, signedAt time.Time, mutate func(*http.Request)) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(e.endpoint, "/")+"/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", "TrentService.DescribeKey")
		sum := sha256.Sum256([]byte(body))
		if err := signer.SignHTTP(context.Background(), creds, req, hex.EncodeToString(sum[:]), "kms", e.region, signedAt); err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			mutate(req)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("X-Amzn-Errortype") + " " + string(b)
	}

	t.Run("valid request", func(t *testing.T) {
		if status, body := send(t, describe, time.Now(), nil); status != 200 {
			t.Fatalf("status %d: %s", status, body)
		}
	})
	t.Run("expired signature", func(t *testing.T) {
		if status, body := send(t, describe, time.Now().Add(-10*time.Minute), nil); status != 400 || !strings.Contains(body, "Signature expired") {
			t.Fatalf("status %d: %s", status, body)
		}
	})
	t.Run("future signature", func(t *testing.T) {
		if status, body := send(t, describe, time.Now().Add(10*time.Minute), nil); status != 400 || !strings.Contains(body, "Signature expired") {
			t.Fatalf("status %d: %s", status, body)
		}
	})
	t.Run("body swapped after signing", func(t *testing.T) {
		status, body := send(t, describe, time.Now(), func(r *http.Request) {
			swapped := `{"KeyId":"` + e.keyID + `" }`
			r.Body = io.NopCloser(strings.NewReader(swapped))
			r.ContentLength = int64(len(swapped))
		})
		if status != 400 || !strings.Contains(body, "InvalidSignatureException") {
			t.Fatalf("status %d: %s", status, body)
		}
	})
	t.Run("target swapped after signing", func(t *testing.T) {
		status, body := send(t, describe, time.Now(), func(r *http.Request) {
			r.Header.Set("X-Amz-Target", "TrentService.Encrypt")
		})
		if status != 400 || !strings.Contains(body, "InvalidSignatureException") {
			t.Fatalf("status %d: %s", status, body)
		}
	})
	t.Run("missing authorization", func(t *testing.T) {
		status, body := send(t, describe, time.Now(), func(r *http.Request) {
			r.Header.Del("Authorization")
		})
		if e.edgeBlocked(status) {
			return
		}
		if status != 400 || !strings.Contains(body, "MissingAuthenticationTokenException") {
			t.Fatalf("status %d: %s", status, body)
		}
	})
	t.Run("query string rejected", func(t *testing.T) {
		status, _ := send(t, describe, time.Now(), func(r *http.Request) {
			r.URL.RawQuery = "x=1"
		})
		if e.edgeBlocked(status) {
			return
		}
		if status != 404 {
			t.Fatalf("status %d", status)
		}
	})
}
