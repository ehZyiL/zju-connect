package desktop

import (
	"bufio"
	"encoding/json"

	"github.com/mythologyli/zju-connect/hublicense"
)

const licenseCapability = "desktop_license_v1"

func (c *control) requireLicense(scanner *bufio.Scanner, first Message) bool {
	if first.Type != "license_begin" || first.Config != nil || !c.issueLicenseChallenge() {
		return false
	}
	var grant Message
	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &grant) != nil || grant.Version != Version || grant.Session != c.session ||
		grant.Type != "license_grant" || !c.acceptLicenseGrant(grant) {
		return false
	}
	return true
}

func (c *control) issueLicenseChallenge() bool {
	challenge, err := c.license.Challenge()
	return err == nil && c.emit(Message{Type: "license_challenge", Kind: challenge.Operation, ChallengeID: challenge.Nonce}) == nil
}

func (c *control) acceptLicenseGrant(message Message) bool {
	var proof hublicense.Proof
	if message.Config != nil || len(message.LicenseProof) > hublicense.MaxTokenSize+512 || json.Unmarshal(message.LicenseProof, &proof) != nil ||
		c.license.Accept(proof) != nil {
		return false
	}
	return c.emit(Message{Type: "license_ready"}) == nil
}

func (c *control) acceptsNewWork() bool {
	return c.ctx.Err() == nil && (c.license == nil || c.license.AcceptsNewWork())
}
