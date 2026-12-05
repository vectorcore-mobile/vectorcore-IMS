package pcscf

// short names a registration or dialog in the log without naming the user.
func short(token string) string { return token[:min(len(token), 9)] }

func kind(d *dialog) string {
	if d.originated {
		return "outgoing"
	}
	return "incoming"
}
