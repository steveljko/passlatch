// Package auth implements the server side of OPAQUE (RFC 9807), WebAuthn
// and sessions. The server never sees the master password: OPAQUE gives it
// a registration record it can verify logins against, nothing more.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/bytemare/opaque"
)

// ErrOPAQUE is returned for any malformed or failed OPAQUE message. The
// cause is not reported to clients.
var ErrOPAQUE = errors.New("opaque protocol failure")

// OPAQUE wraps a configured server. Clients must use the same suite:
// OPRF and AKE on ristretto255 with SHA-512 (the library default), an empty
// context, the user's normalised email as client identity and no server
// identity (the server public key is used).
type OPAQUE struct {
	conf    *opaque.Configuration
	server  *opaque.Server
	fakeKey []byte
	pubKey  []byte
}

func NewOPAQUE(keys *Keys) (*OPAQUE, error) {
	conf := opaque.DefaultConfiguration()
	skm, err := conf.DecodeServerKeyMaterial(keys.OPAQUE)
	if err != nil {
		return nil, err
	}
	srv, err := conf.Server()
	if err != nil {
		return nil, err
	}
	if err := srv.SetKeyMaterial(skm); err != nil {
		return nil, err
	}
	return &OPAQUE{conf: conf, server: srv, fakeKey: subkey(keys.CookieKey, "opaque fake credential"), pubKey: skm.PublicKeyBytes}, nil
}

// ServerPublicKey is the server's long-term OPAQUE public key.
func (o *OPAQUE) ServerPublicKey() []byte { return o.pubKey }

// RegistrationResponse answers a client's registration request. credID
// must be the user's stable ID.
func (o *OPAQUE) RegistrationResponse(request []byte, credID string) ([]byte, error) {
	req, err := o.server.Deserialize.RegistrationRequest(request)
	if err != nil {
		return nil, ErrOPAQUE
	}
	resp, err := o.server.RegistrationResponse(req, []byte(credID), nil)
	if err != nil {
		return nil, ErrOPAQUE
	}
	return resp.Serialize(), nil
}

// ValidateRecord checks that a registration record is well formed.
func (o *OPAQUE) ValidateRecord(record []byte) error {
	if _, err := o.server.Deserialize.RegistrationRecord(record); err != nil {
		return ErrOPAQUE
	}
	return nil
}

// LoginState is kept between login start and finish.
type LoginState struct {
	ClientMAC []byte
}

// LoginStart produces KE2 for a client's KE1. With a nil record it answers
// with a fake record derived from the email, so unknown accounts look the
// same as known ones.
func (o *OPAQUE) LoginStart(ke1Bytes, record []byte, credID, email string) ([]byte, *LoginState, error) {
	ke1, err := o.server.Deserialize.KE1(ke1Bytes)
	if err != nil {
		return nil, nil, ErrOPAQUE
	}
	var rec *opaque.ClientRecord
	if record == nil {
		rec, err = o.conf.GetFakeRecord([]byte(o.fakeCredentialID(email)))
		if err != nil {
			return nil, nil, err
		}
		rec.ClientIdentity = []byte(email)
	} else {
		reg, err := o.server.Deserialize.RegistrationRecord(record)
		if err != nil {
			return nil, nil, ErrOPAQUE
		}
		rec = &opaque.ClientRecord{
			RegistrationRecord:   reg,
			CredentialIdentifier: []byte(credID),
			ClientIdentity:       []byte(email),
		}
	}
	ke2, out, err := o.server.GenerateKE2(ke1, rec)
	if err != nil {
		return nil, nil, ErrOPAQUE
	}
	return ke2.Serialize(), &LoginState{ClientMAC: out.ClientMAC}, nil
}

// LoginFinish verifies the client's KE3.
func (o *OPAQUE) LoginFinish(ke3Bytes []byte, st *LoginState) error {
	ke3, err := o.server.Deserialize.KE3(ke3Bytes)
	if err != nil {
		return ErrOPAQUE
	}
	if err := o.server.LoginFinish(ke3, st.ClientMAC); err != nil {
		return ErrOPAQUE
	}
	return nil
}

// fakeCredentialID is stable per email so repeated probes see consistent
// OPRF evaluations, exactly as they would for a real account.
func (o *OPAQUE) fakeCredentialID(email string) string {
	m := hmac.New(sha256.New, o.fakeKey)
	m.Write([]byte(email))
	return hex.EncodeToString(m.Sum(nil))
}
