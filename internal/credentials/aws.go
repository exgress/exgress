package credentials

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
)

// The Secrets Manager API caps a secret at 64KB; a hard cap here keeps a
// misbehaving backend from ballooning gateway memory.
const maxAWSSecretBytes = 64 << 10

// fetchTimeout bounds one AWS API call. It sits in the request path only on
// a cache miss; a hit never touches the network.
const fetchTimeout = 5 * time.Second

// AWSSecretsManager fetches secrets from AWS Secrets Manager on first use
// and caches them for a TTL. Credentials come from the SDK's default chain
// (environment, shared config or profile, EC2/ECS/EKS role), so nothing
// secret is ever in exgress's configuration: the config maps a secret name
// to an ARN, and an ARN is not a secret.
//
// A name that is not configured, or that AWS reports as not found, is
// returned wrapping ErrNotFound. Every other AWS error is an outage and is
// returned as such, so the receipt can tell the two apart.
type AWSSecretsManager struct {
	arns map[string]string // secret name → ARN or secret id
	ttl  time.Duration

	// fetch performs the AWS call. It is a field so tests can substitute it.
	fetch func(ctx context.Context, arn string) ([]byte, error)

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	secret Secret
	err    error
	at     time.Time
}

// NewAWSSecretsManager builds the provider. region is required. The AWS
// client is created here but makes no network call until the first Get.
func NewAWSSecretsManager(ctx context.Context, region string, arns map[string]string, ttl time.Duration) (*AWSSecretsManager, error) {
	if region == "" {
		return nil, errors.New("credentials: aws_secrets_manager: region is required")
	}
	if len(arns) == 0 {
		return nil, errors.New("credentials: aws_secrets_manager: at least one secret mapping is required")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("credentials: aws_secrets_manager: load AWS config: %w", err)
	}
	client := secretsmanager.NewFromConfig(cfg)
	return &AWSSecretsManager{
		arns:  arns,
		ttl:   ttl,
		cache: make(map[string]cacheEntry),
		fetch: func(ctx context.Context, arn string) ([]byte, error) {
			return fetchSecretValue(ctx, client, arn)
		},
	}, nil
}

// Get returns a copy of the named secret, fetching it when its cache entry
// is missing or older than the TTL. Errors are cached for the same TTL as
// values, so a secret that is missing in AWS does not cost every denied
// request an API call.
func (a *AWSSecretsManager) Get(secretName string) ([]byte, error) {
	arn, ok := a.arns[secretName]
	if !ok {
		return nil, fmt.Errorf("secret %q: %w", secretName, ErrNotFound)
	}

	a.mu.Lock()
	if e, ok := a.cache[secretName]; ok && time.Since(e.at) < a.ttl {
		a.mu.Unlock()
		if e.err != nil {
			return nil, e.err
		}
		return copyBytes(e.secret.b), nil
	}
	a.mu.Unlock()

	// Fetch outside the lock so one slow call to AWS never stalls lookups
	// for other secret names. A cold secret can therefore be fetched more
	// than once under concurrency; every fetch returns the same value and
	// the last writer wins. Holding the mutex across a network call would
	// let one unreachable secret block every other lookup.
	raw, err := a.fetch(context.Background(), arn)

	a.mu.Lock()
	entry := cacheEntry{at: time.Now(), err: err}
	if err == nil {
		entry.secret = NewSecret(raw)
	}
	a.cache[secretName] = entry
	a.mu.Unlock()

	if err != nil {
		return nil, err
	}
	return copyBytes(raw), nil
}

// fetchSecretValue is the real AWS call.
func fetchSecretValue(ctx context.Context, client *secretsmanager.Client, arn string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	out, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(arn),
	})
	if err != nil {
		var nf *types.ResourceNotFoundException
		if errors.As(err, &nf) {
			return nil, fmt.Errorf("aws secrets manager: %w", ErrNotFound)
		}
		return nil, fmt.Errorf("aws secrets manager: %w", err)
	}
	var raw []byte
	switch {
	case out.SecretString != nil:
		raw = []byte(*out.SecretString)
	case len(out.SecretBinary) > 0:
		raw = out.SecretBinary
	default:
		return nil, errors.New("aws secrets manager: secret has neither SecretString nor SecretBinary")
	}
	if len(raw) == 0 {
		return nil, errors.New("aws secrets manager: secret is empty")
	}
	if len(raw) > maxAWSSecretBytes {
		zero(raw)
		return nil, fmt.Errorf("aws secrets manager: secret exceeds %d bytes", maxAWSSecretBytes)
	}
	return raw, nil
}

// Release zeroes every cached secret. The gateway calls it on shutdown.
func (a *AWSSecretsManager) Release() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.cache {
		e.secret.Release()
	}
	a.cache = make(map[string]cacheEntry)
}

func copyBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
