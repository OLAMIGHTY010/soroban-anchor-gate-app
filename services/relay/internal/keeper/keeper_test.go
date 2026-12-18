package keeper

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/soroban-anchor-gate/relay/internal/store"
	"github.com/soroban-anchor-gate/relay/internal/tx"
)

const testContractID = "CBIHLECKLMXYK6FPHSGGVYF6AHNFRHR3T5EIFIS3PFQDFKDQWNR25PHT"

type ed25519TestSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestSigner(t *testing.T) *ed25519TestSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 keypair: %v", err)
	}
	return &ed25519TestSigner{pub: pub, priv: priv}
}

func (s *ed25519TestSigner) PublicKey(_ context.Context) ([]byte, error) {
	return s.pub, nil
}

func (s *ed25519TestSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

func TestBuildClaimRefundTransaction_ValidSorobanInvokeHostFunctionXDR(t *testing.T) {
	signer := newTestSigner(t)
	st := store.NewMemoryStore(500)
	k := NewKeeper(
		"https://soroban-testnet.stellar.org",
		testContractID,
		st,
		signer,
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
	)

	escrow := &EscrowState{
		EventID:  "evt-42",
		EscrowID: 42,
	}
	const latestLedger = uint32(512345)

	xdrStr, err := k.buildClaimRefundTransaction(escrow, latestLedger)
	if err != nil {
		t.Fatalf("buildClaimRefundTransaction unexpected error: %v", err)
	}

	raw, err := base64.StdEncoding.DecodeString(xdrStr)
	if err != nil {
		t.Fatalf("serialized XDR is not valid base64: %v", err)
	}

	// XDR structures must always be 4-byte aligned.
	if len(raw)%4 != 0 {
		t.Fatalf("expected 4-byte aligned XDR, got %d bytes", len(raw))
	}

	// Verify exact binary layout of ENVELOPE_TYPE_TX TransactionV1Envelope.
	offset := 0
	readU32 := func() uint32 {
		v := binary.BigEndian.Uint32(raw[offset : offset+4])
		offset += 4
		return v
	}
	readU64 := func() uint64 {
		v := binary.BigEndian.Uint64(raw[offset : offset+8])
		offset += 8
		return v
	}

	if envType := readU32(); envType != 2 {
		t.Fatalf("envelopeType = %d, want 2 (ENVELOPE_TYPE_TX)", envType)
	}
	if keyType := readU32(); keyType != 0 {
		t.Fatalf("sourceAccount keyType = %d, want 0 (KEY_TYPE_ED25519)", keyType)
	}
	if !bytes.Equal(raw[offset:offset+32], signer.pub) {
		t.Fatal("encoded sourceAccount ed25519 public key mismatch")
	}
	offset += 32

	if fee := readU32(); fee != 100 {
		t.Fatalf("fee = %d, want 100", fee)
	}
	if seqNum := readU64(); seqNum != uint64(latestLedger+1) {
		t.Fatalf("seqNum = %d, want %d", seqNum, latestLedger+1)
	}
	if precond := readU32(); precond != 0 {
		t.Fatalf("preconditions = %d, want 0 (PRECOND_NONE)", precond)
	}
	if memo := readU32(); memo != 0 {
		t.Fatalf("memo = %d, want 0 (MEMO_NONE)", memo)
	}
	if opCount := readU32(); opCount != 1 {
		t.Fatalf("operations count = %d, want 1", opCount)
	}
	if opSrcPresent := readU32(); opSrcPresent != 0 {
		t.Fatalf("operation sourceAccount present flag = %d, want 0", opSrcPresent)
	}
	if opType := readU32(); opType != 24 {
		t.Fatalf("operation type = %d, want 24 (INVOKE_HOST_FUNCTION)", opType)
	}
	if hfType := readU32(); hfType != 0 {
		t.Fatalf("hostFunction type = %d, want 0 (HOST_FUNCTION_TYPE_INVOKE_CONTRACT)", hfType)
	}
	if addrType := readU32(); addrType != 1 {
		t.Fatalf("contractAddress type = %d, want 1 (SC_ADDRESS_TYPE_CONTRACT)", addrType)
	}

	wantContractHash, err := tx.DecodeContractID(testContractID)
	if err != nil {
		t.Fatalf("DecodeContractID: %v", err)
	}
	if !bytes.Equal(raw[offset:offset+32], wantContractHash[:]) {
		t.Fatal("encoded contract hash mismatch")
	}
	offset += 32

	fnLen := int(readU32())
	if fnLen != len("claim_refund") {
		t.Fatalf("functionName len = %d, want %d", fnLen, len("claim_refund"))
	}
	if fn := string(raw[offset : offset+fnLen]); fn != "claim_refund" {
		t.Fatalf("functionName = %q, want claim_refund", fn)
	}
	offset += fnLen

	if argCount := readU32(); argCount != 2 {
		t.Fatalf("invoke args count = %d, want 2", argCount)
	}
	if arg0Disc := readU32(); arg0Disc != 5 {
		t.Fatalf("arg[0] SCValType = %d, want 5 (SCV_U64)", arg0Disc)
	}
	if arg0Val := readU64(); arg0Val != 42 {
		t.Fatalf("arg[0] escrow_id = %d, want 42", arg0Val)
	}
	if arg1Disc := readU32(); arg1Disc != 18 {
		t.Fatalf("arg[1] SCValType = %d, want 18 (SCV_ADDRESS)", arg1Disc)
	}
	if callerAddrType := readU32(); callerAddrType != 0 {
		t.Fatalf("arg[1] SCAddressType = %d, want 0 (SC_ADDRESS_TYPE_ACCOUNT)", callerAddrType)
	}
	if callerKeyType := readU32(); callerKeyType != 0 {
		t.Fatalf("arg[1] PublicKeyType = %d, want 0 (PUBLIC_KEY_TYPE_ED25519)", callerKeyType)
	}
	if !bytes.Equal(raw[offset:offset+32], signer.pub) {
		t.Fatal("arg[1] caller public key mismatch")
	}
	offset += 32

	if authLen := readU32(); authLen != 0 {
		t.Fatalf("auth len = %d, want 0", authLen)
	}
	if extV := readU32(); extV != 0 {
		t.Fatalf("tx ext = %d, want 0", extV)
	}
	if sigLen := readU32(); sigLen != 0 {
		t.Fatalf("signatures len = %d, want 0", sigLen)
	}
	if offset != len(raw) {
		t.Fatalf("unconsumed trailing bytes: parsed %d of %d", offset, len(raw))
	}

	// Verify the built TransactionV1Envelope is accepted by BuildFeeBump.
	feeBump, err := tx.BuildFeeBump("Test SDF Network ; September 2015", signer.pub, 500, xdrStr)
	if err != nil {
		t.Fatalf("tx.BuildFeeBump rejected built TransactionV1Envelope: %v", err)
	}
	if feeBump == nil || feeBump.Hash == ([32]byte{}) {
		t.Fatal("expected valid UnsignedFeeBump from claim_refund envelope")
	}
}

func TestBuildClaimRefundTransaction_ValidationErrors(t *testing.T) {
	signer := newTestSigner(t)
	st := store.NewMemoryStore(500)

	cases := []struct {
		name       string
		contractID string
		signer     Signer
		escrow     *EscrowState
	}{
		{
			name:       "nil escrow",
			contractID: testContractID,
			signer:     signer,
			escrow:     nil,
		},
		{
			name:       "zero escrow ID",
			contractID: testContractID,
			signer:     signer,
			escrow:     &EscrowState{EscrowID: 0},
		},
		{
			name:       "nil signer",
			contractID: testContractID,
			signer:     nil,
			escrow:     &EscrowState{EscrowID: 1},
		},
		{
			name:       "empty contract ID",
			contractID: "",
			signer:     signer,
			escrow:     &EscrowState{EscrowID: 1},
		},
		{
			name:       "account address instead of contract ID",
			contractID: "GCHIAK3LLDWJ5N4Z4TH6GHCH2LQX5SUL2WEU42I324CFXGDUWXMNNSDZ",
			signer:     signer,
			escrow:     &EscrowState{EscrowID: 1},
		},
		{
			name:       "bad checksum contract ID",
			contractID: "CBIHLECKLMXYK6FPHSGGVYF6AHNFRHR3T5EIFIS3PFQDFKDQWNR25PHA",
			signer:     signer,
			escrow:     &EscrowState{EscrowID: 1},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := NewKeeper("https://soroban-testnet.stellar.org", tc.contractID, st, tc.signer)
			if _, err := k.buildClaimRefundTransaction(tc.escrow, 1000); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestKeeper_DedicatedHTTPClientAndClaimRefundFlow(t *testing.T) {
	signer := newTestSigner(t)
	st := store.NewMemoryStore(500)
	_ = st.RecordObserved("evt-claim-7")

	var submittedTxXDR string
	rpcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/transactions":
			var body struct {
				Transaction string `json:"transaction"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode /transactions body: %v", err)
			}
			submittedTxXDR = body.Transaction
			_, _ = io.WriteString(w, `{"hash":"abcdef0123456789"}`)
		default:
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"sequence":888000}}`)
		}
	}))
	defer rpcServer.Close()

	k := NewKeeper(
		rpcServer.URL,
		testContractID,
		st,
		signer,
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
	)

	if k.httpClient == nil || k.httpClient == http.DefaultClient {
		t.Fatal("expected keeper to use a dedicated http.Client instead of http.DefaultClient")
	}
	if k.httpClient.Timeout <= 0 {
		t.Fatalf("expected positive explicit timeout on dedicated http.Client, got %v", k.httpClient.Timeout)
	}

	// Custom client with zero timeout still gets a positive explicit timeout
	kZeroTimeout := NewKeeper(rpcServer.URL, testContractID, st, signer, WithHTTPClient(&http.Client{}))
	if kZeroTimeout.httpClient.Timeout <= 0 {
		t.Fatalf("expected WithHTTPClient to enforce positive timeout, got %v", kZeroTimeout.httpClient.Timeout)
	}

	escrow := &EscrowState{
		EventID:  "evt-claim-7",
		EscrowID: 7,
	}
	if err := k.claimRefund(context.Background(), escrow); err != nil {
		t.Fatalf("claimRefund failed: %v", err)
	}

	if submittedTxXDR == "" {
		t.Fatal("expected signed XDR transaction to be submitted to RPC")
	}

	signedBytes, err := base64.StdEncoding.DecodeString(submittedTxXDR)
	if err != nil {
		t.Fatalf("submitted XDR is not valid base64: %v", err)
	}
	if got := int32(binary.BigEndian.Uint32(signedBytes[:4])); got != 2 {
		t.Fatalf("submitted envelope type = %d, want 2", got)
	}
	// Last 72 bytes of signed TransactionV1Envelope are hint(4) + len(4) + signature(64),
	// preceded by signature count = 1 (int32).
	sigCountOffset := len(signedBytes) - (4 + 4 + 4 + ed25519.SignatureSize)
	if sigCount := int32(binary.BigEndian.Uint32(signedBytes[sigCountOffset : sigCountOffset+4])); sigCount != 1 {
		t.Fatalf("submitted envelope signature count = %d, want 1", sigCount)
	}

	// Timeout enforcement test: ensure short client timeout interrupts slow RPC endpoints
	slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowServer.Close()

	fastTimeoutKeeper := NewKeeper(
		slowServer.URL,
		testContractID,
		st,
		signer,
		WithHTTPClient(&http.Client{Timeout: 40 * time.Millisecond}),
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
	)
	if _, err := fastTimeoutKeeper.getLatestLedger(context.Background()); err == nil {
		t.Fatal("expected timeout error from dedicated http.Client on slow RPC server")
	}
}
