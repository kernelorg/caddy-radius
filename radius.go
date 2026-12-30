package caddyradius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"
)

// request builds an Access-Request signed with Message-Authenticator.
func (a *Auth) request(name, pass string) (*radius.Packet, error) {
	secret := a.Secret
	if a.radsec != nil {
		secret = radsecSecret
	}
	p := radius.New(radius.CodeAccessRequest, []byte(secret))
	if err := rfc2865.UserName_SetString(p, name); err != nil {
		return nil, err
	}
	if err := rfc2865.UserPassword_SetString(p, pass); err != nil {
		return nil, err
	}
	if err := rfc2865.NASIdentifier_SetString(p, a.NASIdentifier); err != nil {
		return nil, err
	}
	sum, err := messageAuthenticator(p, p.Authenticator)
	if err != nil {
		return nil, err
	}
	return p, rfc2869.MessageAuthenticator_Set(p, sum)
}

// messageAuthenticator is HMAC-MD5 over the packet with the request
// authenticator and a zeroed Message-Authenticator attribute (RFC 3579).
// It leaves the attribute zeroed in p.
func messageAuthenticator(p *radius.Packet, requestAuth [16]byte) ([]byte, error) {
	if err := rfc2869.MessageAuthenticator_Set(p, make([]byte, 16)); err != nil {
		return nil, err
	}
	raw, err := p.MarshalBinary()
	if err != nil {
		return nil, err
	}
	copy(raw[4:20], requestAuth[:])
	mac := hmac.New(md5.New, p.Secret)
	mac.Write(raw)
	return mac.Sum(nil), nil
}

func (a *Auth) radiusCheck(ctx context.Context, name, pass string) (bool, error) {
	// Longer than the 253 byte attribute limit can never be valid.
	if len(name) > 253 || len(pass) > 128 {
		return false, nil
	}
	p, err := a.request(name, pass)
	if err != nil {
		return false, err
	}
	client := radius.Client{Retry: time.Second, MaxPacketErrors: 3}
	var last error
	for _, server := range a.Servers {
		sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		var reply *radius.Packet
		if c := a.radsec[server]; c != nil {
			reply, err = c.exchange(sctx, p)
		} else {
			reply, err = client.Exchange(sctx, p, server)
		}
		cancel()
		if err != nil {
			last = fmt.Errorf("%s: %w", server, err)
			continue
		}
		if got, err := rfc2869.MessageAuthenticator_Lookup(reply); err == nil {
			got = append([]byte(nil), got...)
			want, err := messageAuthenticator(reply, p.Authenticator)
			if err != nil {
				return false, err
			}
			if !hmac.Equal(got, want) {
				return false, errors.New("bad Message-Authenticator in reply")
			}
		}
		if reply.Code != radius.CodeAccessAccept {
			return false, nil
		}
		if a.RequireFilterID == "" {
			return true, nil
		}
		ids, err := rfc2865.FilterID_GetStrings(reply)
		if err != nil {
			return false, err
		}
		for _, id := range ids {
			if id == a.RequireFilterID {
				return true, nil
			}
		}
		a.logger.Info("password accepted, but required Filter-Id is missing",
			zap.String("user", name), zap.String("filter_id", a.RequireFilterID))
		return false, nil
	}
	return false, fmt.Errorf("no RADIUS server answered: %w", last)
}
