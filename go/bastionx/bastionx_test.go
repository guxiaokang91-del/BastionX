package bastionx

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type testVectors struct {
	Block struct {
		Key        string `json:"key"`
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	} `json:"block"`
	CTR struct {
		Key        string `json:"key"`
		Nonce      string `json:"nonce"`
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	} `json:"ctr"`
	CBC struct {
		Key        string `json:"key"`
		IV         string `json:"iv"`
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	} `json:"cbc"`
	CBCHMAC struct {
		Key               string `json:"key"`
		IV                string `json:"iv"`
		Plaintext         string `json:"plaintext"`
		CiphertextWithTag string `json:"ciphertext_with_tag"`
	} `json:"cbc_hmac"`
	XTSExact struct {
		Key1       string `json:"key1"`
		Key2       string `json:"key2"`
		Sector     uint64 `json:"sector"`
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	} `json:"xts_exact"`
	XTSCTS struct {
		Key1       string `json:"key1"`
		Key2       string `json:"key2"`
		Sector     uint64 `json:"sector"`
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	} `json:"xts_cts"`
	Hash struct {
		Empty        string `json:"empty"`
		Hello        string `json:"hello"`
		Long100Input string `json:"long100_input"`
		Long100      string `json:"long100"`
	} `json:"hash"`
	XOF struct {
		InputUTF8 string `json:"input_utf8"`
		Length    int    `json:"length"`
		Output    string `json:"output"`
	} `json:"xof"`
	HMAC struct {
		Key             string `json:"key"`
		MessageUTF8     string `json:"message_utf8"`
		Output          string `json:"output"`
		LongKey         string `json:"long_key"`
		LongMessageUTF8 string `json:"long_message_utf8"`
		LongOutput      string `json:"long_output"`
	} `json:"hmac"`
	HKDF struct {
		IKM      string `json:"ikm"`
		Salt     string `json:"salt"`
		InfoUTF8 string `json:"info_utf8"`
		Length   int    `json:"length"`
		Output   string `json:"output"`
	} `json:"hkdf"`
	PBKDF2 struct {
		PasswordUTF8 string `json:"password_utf8"`
		SaltUTF8     string `json:"salt_utf8"`
		Iterations   int    `json:"iterations"`
		Length       int    `json:"length"`
		Output       string `json:"output"`
	} `json:"pbkdf2"`
	DeriveKey struct {
		ContextUTF8 string `json:"context_utf8"`
		KeyMaterial string `json:"key_material"`
		Length      int    `json:"length"`
		Output      string `json:"output"`
	} `json:"derive_key"`
	AEAD struct {
		Key               string `json:"key"`
		Nonce             string `json:"nonce"`
		ADUTF8            string `json:"ad_utf8"`
		Plaintext         string `json:"plaintext"`
		CiphertextWithTag string `json:"ciphertext_with_tag"`
	} `json:"aead"`
	AEADSIV struct {
		Key               string `json:"key"`
		Nonce             string `json:"nonce"`
		ADUTF8            string `json:"ad_utf8"`
		Plaintext         string `json:"plaintext"`
		CiphertextWithTag string `json:"ciphertext_with_tag"`
	} `json:"aead_siv"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode failed: %v", err)
	}
	return b
}

func TestCrossPlatformVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "test_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v testVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}

	ct, err := BlockEncrypt(mustHex(t, v.Block.Key), mustHex(t, v.Block.Plaintext))
	if err != nil || hex.EncodeToString(ct) != v.Block.Ciphertext {
		t.Fatalf("BlockEncrypt mismatch")
	}
	pt, err := BlockDecrypt(mustHex(t, v.Block.Key), ct)
	if err != nil || hex.EncodeToString(pt) != v.Block.Plaintext {
		t.Fatalf("BlockDecrypt mismatch")
	}

	ctrOut, err := CTRCrypt(mustHex(t, v.CTR.Key), mustHex(t, v.CTR.Nonce), mustHex(t, v.CTR.Plaintext))
	if err != nil || hex.EncodeToString(ctrOut) != v.CTR.Ciphertext {
		t.Fatalf("CTRCrypt mismatch")
	}

	cbcOut, err := CBCEncrypt(mustHex(t, v.CBC.Key), mustHex(t, v.CBC.IV), mustHex(t, v.CBC.Plaintext))
	if err != nil || hex.EncodeToString(cbcOut) != v.CBC.Ciphertext {
		t.Fatalf("CBCEncrypt mismatch")
	}
	cbcDec, err := CBCDecrypt(mustHex(t, v.CBC.Key), mustHex(t, v.CBC.IV), cbcOut)
	if err != nil || hex.EncodeToString(cbcDec) != v.CBC.Plaintext {
		t.Fatalf("CBCDecrypt mismatch")
	}

	chOut, err := CBCHMACEncrypt(mustHex(t, v.CBCHMAC.Key), mustHex(t, v.CBCHMAC.IV), mustHex(t, v.CBCHMAC.Plaintext))
	if err != nil || hex.EncodeToString(chOut) != v.CBCHMAC.CiphertextWithTag {
		t.Fatalf("CBCHMACEncrypt mismatch")
	}
	chDec, err := CBCHMACDecrypt(mustHex(t, v.CBCHMAC.Key), mustHex(t, v.CBCHMAC.IV), chOut)
	if err != nil || hex.EncodeToString(chDec) != v.CBCHMAC.Plaintext {
		t.Fatalf("CBCHMACDecrypt mismatch")
	}

	x1, err := XTSEncrypt(mustHex(t, v.XTSExact.Key1), mustHex(t, v.XTSExact.Key2), v.XTSExact.Sector, mustHex(t, v.XTSExact.Plaintext))
	if err != nil || hex.EncodeToString(x1) != v.XTSExact.Ciphertext {
		t.Fatalf("XTSEncrypt exact mismatch")
	}
	x2, err := XTSEncrypt(mustHex(t, v.XTSCTS.Key1), mustHex(t, v.XTSCTS.Key2), v.XTSCTS.Sector, mustHex(t, v.XTSCTS.Plaintext))
	if err != nil || hex.EncodeToString(x2) != v.XTSCTS.Ciphertext {
		t.Fatalf("XTSEncrypt CTS mismatch")
	}
	x2d, err := XTSDecrypt(mustHex(t, v.XTSCTS.Key1), mustHex(t, v.XTSCTS.Key2), v.XTSCTS.Sector, x2)
	if err != nil || hex.EncodeToString(x2d) != v.XTSCTS.Plaintext {
		t.Fatalf("XTSDecrypt CTS mismatch")
	}

	hEmpty := Hash(nil)
	if hex.EncodeToString(hEmpty[:]) != v.Hash.Empty {
		t.Fatalf("Hash empty mismatch")
	}
	hHello := Hash([]byte("Hello, BastionX v2.0!"))
	if hex.EncodeToString(hHello[:]) != v.Hash.Hello {
		t.Fatalf("Hash hello mismatch")
	}
	xofOut, err := XOF([]byte(v.XOF.InputUTF8), v.XOF.Length)
	if err != nil || hex.EncodeToString(xofOut) != v.XOF.Output {
		t.Fatalf("XOF mismatch")
	}
	hm := HMAC(mustHex(t, v.HMAC.Key), []byte(v.HMAC.MessageUTF8))
	if hex.EncodeToString(hm[:]) != v.HMAC.Output {
		t.Fatalf("HMAC mismatch")
	}
	hk, err := HKDF(mustHex(t, v.HKDF.IKM), mustHex(t, v.HKDF.Salt), []byte(v.HKDF.InfoUTF8), v.HKDF.Length)
	if err != nil || hex.EncodeToString(hk) != v.HKDF.Output {
		t.Fatalf("HKDF mismatch")
	}
	pb, err := PBKDF2([]byte(v.PBKDF2.PasswordUTF8), []byte(v.PBKDF2.SaltUTF8), v.PBKDF2.Iterations, v.PBKDF2.Length)
	if err != nil || hex.EncodeToString(pb) != v.PBKDF2.Output {
		t.Fatalf("PBKDF2 mismatch")
	}
	dk, err := DeriveKey([]byte(v.DeriveKey.ContextUTF8), mustHex(t, v.DeriveKey.KeyMaterial), v.DeriveKey.Length)
	if err != nil || hex.EncodeToString(dk) != v.DeriveKey.Output {
		t.Fatalf("DeriveKey mismatch")
	}

	aeadOut, err := AEADSeal(mustHex(t, v.AEAD.Key), mustHex(t, v.AEAD.Nonce), mustHex(t, v.AEAD.Plaintext), []byte(v.AEAD.ADUTF8))
	if err != nil || hex.EncodeToString(aeadOut) != v.AEAD.CiphertextWithTag {
		t.Fatalf("AEADSeal mismatch")
	}
	aeadDec, err := AEADOpen(mustHex(t, v.AEAD.Key), mustHex(t, v.AEAD.Nonce), aeadOut, []byte(v.AEAD.ADUTF8))
	if err != nil || hex.EncodeToString(aeadDec) != v.AEAD.Plaintext {
		t.Fatalf("AEADOpen mismatch")
	}

	sivOut, err := AEADSIVSeal(mustHex(t, v.AEADSIV.Key), mustHex(t, v.AEADSIV.Nonce), mustHex(t, v.AEADSIV.Plaintext), []byte(v.AEADSIV.ADUTF8))
	if err != nil || hex.EncodeToString(sivOut) != v.AEADSIV.CiphertextWithTag {
		t.Fatalf("AEADSIVSeal mismatch")
	}
	sivDec, err := AEADSIVOpen(mustHex(t, v.AEADSIV.Key), mustHex(t, v.AEADSIV.Nonce), sivOut, []byte(v.AEADSIV.ADUTF8))
	if err != nil || hex.EncodeToString(sivDec) != v.AEADSIV.Plaintext {
		t.Fatalf("AEADSIVOpen mismatch")
	}
}
