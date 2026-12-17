package service

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/rawbytedev/blindvault/v2/pkg/apperr"
	"github.com/rawbytedev/blindvault/v2/pkg/errors"
	"github.com/rawbytedev/blindvault/v2/pkg/metrics"

	"github.com/rawbytedev/blindvault/v2/internal/helper"
	"github.com/rawbytedev/blindvault/v2/internal/storage"
	"github.com/rawbytedev/blindvault/v2/pkg/crypto"
)

type CredentialService struct {
	engine          crypto.Engine
	config          *Config
	store           storage.NullifierStore
	revocationStore storage.RevocationStore
	metrics         metrics.MetricsReporter
}

func (s *CredentialService) Close() error {
	if s == nil {
		return nil
	}

	var Err error
	if s.store != nil {
		if err := s.store.Close(); err != nil && Err == nil {
			Err = err
		}
	}
	// additionally close revocation store if it's a separate Redis client
	// avoid closing the same Redis client twice if revocation store is using the same client as nullifier store
	if s.config.RevocationRedisAddr != "" && s.revocationStore != nil {
		if err := s.revocationStore.Close(); err != nil && Err == nil {
			Err = err
		}
	}
	return Err
}

func NewCredentialService(cfg *Config, store storage.NullifierStore, revocationStore storage.RevocationStore, metrics metrics.MetricsReporter) CredentialIssuer {
	return &CredentialService{
		engine:          crypto.NewBLS12Engine(),
		config:          cfg,
		store:           store,
		revocationStore: revocationStore,
		metrics:         metrics,
	}
}

// Ping checks the health of the underlying stores (nullifier and revocation).
func (s *CredentialService) Ping(ctx context.Context) error {
	if s.store == nil {
		return fmt.Errorf("nullifier store is not configured")
	}
	if s.revocationStore == nil {
		return fmt.Errorf("revocation store is not configured")
	}
	if err := s.store.Ping(ctx); err != nil {
		return fmt.Errorf("nullifier store ping failed: %w", err)
	}
	if err := s.revocationStore.Ping(ctx); err != nil {
		return fmt.Errorf("revocation store ping failed: %w", err)
	}
	return nil
}

// Issue issues a blind credential for a given blinded message and credential class.
func (s *CredentialService) Issue(ctx context.Context, blindedHex, class string) (*IssueResult, error) {
	// 1. Validate class
	if class == "" {
		return nil, errors.New(ctx, "credential_class cannot be empty")
	}

	// 2. Decode blinded message
	blindedBytes, err := hex.DecodeString(blindedHex)
	if err != nil {
		return nil, errors.Wrap(ctx, err, "invalid blinded_message hex")
	}

	if err := helper.CheckContext(ctx); err != nil {
		return nil, errors.Wrap(ctx, err, "request cancelled before deserializing blinded_message")
	}

	blinded, err := crypto.DeserializeG1(blindedBytes)
	if err != nil {
		return nil, errors.Wrap(ctx, err, "invalid blinded_message point")
	}

	// 3. Derive signing key for this epoch and class
	masterSeed, err := s.config.MasterSeed()
	if err != nil {
		return nil, errors.Wrap(ctx, err, "master seed error")
	}

	sk, err := crypto.DeriveSigningKey(masterSeed, s.config.ActiveEpoch, class)
	if err != nil {
		return nil, errors.Wrap(ctx, err, "key derivation failed")
	}

	// 4. Sign the blinded message
	blindSig, err := s.engine.SignBlinded(blinded, sk)
	if err != nil {
		return nil, errors.Wrap(ctx, err, "signing failed")
	}

	if err := helper.CheckContext(ctx); err != nil {
		return nil, errors.Wrap(ctx, err, "request cancelled before DLEQ proof generation")
	}

	// 5. Get public key and generate DLEQ proof
	pk := sk.PubKey()
	proof, err := s.engine.DLEQProve(sk, blinded, pk)
	if err != nil {
		return nil, errors.Wrap(ctx, err, "DLEQ proof generation failed")
	}
	S := proof.S.Bytes()
	C := proof.C.Bytes()
	// 6. Build response
	return &IssueResult{
		BlindSignature: hex.EncodeToString(blindSig.Compress()),
		PublicKey:      hex.EncodeToString(pk.Compress()),
		KeyEpoch:       s.config.ActiveEpoch,
		Proof: &DLEQProofSerialized{
			R1: hex.EncodeToString(proof.R1.Compress()),
			R2: hex.EncodeToString(proof.R2.Compress()),
			S:  hex.EncodeToString(S[:]),
			C:  hex.EncodeToString(C[:]),
		},
	}, nil
}

// Consume verifies and consumes an unblinded credential.
func (s *CredentialService) Consume(ctx context.Context, sigHex, preimageHex, class, epoch string) (*ConsumeResult, error) {
	// 1. Validate inputs
	// Note: input passed are already validated those additional checks
	// are for unexpected events
	if class == "" {
		return nil, apperr.New(apperr.CodeInvalidArgument, "credential_class is required")
	}
	if epoch == "" {
		return nil, apperr.New(apperr.CodeInvalidArgument, "key_epoch is required")
	}

	// 2. Verify epoch is supported
	if !s.config.IsEpochSupported(epoch) {
		return nil, apperr.New(apperr.CodeInvalidArgument, "unsupported key_epoch")
	}
	if s.revocationStore != nil {
		revoked, entry, err := s.revocationStore.IsRevoked(class, epoch)
		if err != nil {
			return nil, apperr.Wrap(apperr.CodeUnavailable, err, "revocation check failed")
		}
		if revoked {
			msg := "credential class revoked"
			if entry != nil && entry.Reason != "" {
				msg += ": " + entry.Reason
			}
			return &ConsumeResult{Error: msg, Status: ConsumeRevoked}, nil
		}
	}

	// 3. Decode signature and preimageHex
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		return nil, apperr.Wrap(apperr.CodeInvalidArgument, err, "invalid signature hex")
	}
	preimageBytes, err := hex.DecodeString(preimageHex)
	if err != nil {
		return nil, apperr.Wrap(apperr.CodeInvalidArgument, err, "invalid preimage hex")
	}

	sig, err := crypto.DeserializeG1(sigBytes)
	if err != nil {
		return nil, apperr.Wrap(apperr.CodeInvalidArgument, err, "invalid signature point")
	}
	// witness is computed by the server using the preimageHex from client
	// avoids crafted credentials
	witness, err := s.engine.HashToCurve(preimageBytes, s.config.DSTBytes())
	if err != nil {
		return nil, apperr.Wrap(apperr.CodeInternal, err, "witness: hashToCurve error")
	}

	// 4. Derive signing key for the presented epoch and class
	masterSeed, err := s.config.MasterSeed()
	if err != nil {
		return nil, apperr.Wrap(apperr.CodeInternal, err, "master seed error")
	}

	sk, err := crypto.DeriveSigningKey(masterSeed, epoch, class)
	if err != nil {
		return nil, apperr.Wrap(apperr.CodeInternal, err, "key derivation failed")
	}
	pk := sk.PubKey()

	// 5. Verify the signature against the witness using VerifyPoint
	//    This checks: e(σ, G₂) == e(Y, PK)
	if err := helper.CheckContext(ctx); err != nil {
		return nil, apperr.Wrap(apperr.CodeUnavailable, err, "request cancelled before verification")
	}

	if !s.engine.VerifyPoint(sig, witness, pk) {
		return nil, apperr.New(apperr.CodeInvalidArgument, "invalid signature")
	}

	// 6. Compute nullifier and check replay
	nullifier := crypto.ComputeNullifier(epoch, class, sig)
	isNew, err := s.store.CheckAndStore(ctx, nullifier)
	if err != nil {
		s.nullifierstore("check: failure", err.Error())
		return nil, apperr.Wrap(apperr.CodeUnavailable, err, "nullifier store error")
	}

	if !isNew {
		s.nullifierstore("check", "duplicate")
		return &ConsumeResult{Error: "credential already redeemed", Status: ConsumeDuplicate}, nil
	}
	s.nullifierstore("check", "unique")

	return &ConsumeResult{Status: ConsumeAccepted}, nil
}

// Metrics
func (s *CredentialService) nullifierstore(state string, result string) {
	if s.metrics != nil {
		s.metrics.RecordNullifierStore(state, result)
	}
}

// ----- Result Types -----
type IssueResult struct {
	BlindSignature string
	PublicKey      string
	KeyEpoch       string
	Proof          *DLEQProofSerialized
}

type DLEQProofSerialized struct {
	R1 string
	R2 string
	S  string
	C  string
}
type ConsumeStatus string

const (
	ConsumeAccepted  ConsumeStatus = "accepted"
	ConsumeDuplicate ConsumeStatus = "duplicate"
	ConsumeRevoked   ConsumeStatus = "revoked"
)

type ConsumeResult struct {
	Status ConsumeStatus
	Error  string
}
