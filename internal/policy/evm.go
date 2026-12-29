package policy

import "errors"

func (a AccessList) evmSignerMatches(service, address string) bool {
	for _, role := range a.Roles {
		if grant := role.Access[service].EVM; grant != nil && grant.Signer != address {
			return false
		}
	}
	return true
}

func (c *Config) checkEVMGrant(service string, access Access) error {
	switch {
	case c.Services[service].Auth != AuthEVM:
		return errors.New("EVM orders require an evm-polymarket service")
	case c.Notify == nil:
		return errors.New("EVM orders require owner notifications")
	case access.Expires == nil || access.Expires.IsZero():
		return errors.New("EVM orders require an explicit expiry")
	case access.DailyRequests != 0 || !access.AllowsMethod("GET") || !access.AllowsMethod("POST") || !access.AllowsMethod("DELETE") || !access.AllowsPath("/order") || !access.AllowsPath("/orders"):
		return errors.New("EVM orders require placement, lookup and cancellation without a request quota; the order cap is separate")
	}
	return access.EVM.Validate()
}
