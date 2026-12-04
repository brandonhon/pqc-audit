package audit

import "context"

// LocalChecks audits this machine. The checks share one view of the system,
// gathered when the first one runs.
func LocalChecks() []Check {
	var e *sysEnv
	with := func(f func(*sysEnv, context.Context, *Reporter)) func(context.Context, *Reporter) {
		return func(ctx context.Context, r *Reporter) {
			if e == nil {
				e = newSysEnv(ctx)
			}
			f(e, ctx, r)
		}
	}
	return []Check{
		{"ssh-version", "OpenSSH version", with((*sysEnv).checkVersions)},
		{"ssh-server", "SSH server settings", with((*sysEnv).checkSSHServer)},
		{"ssh-client", "SSH client settings", with((*sysEnv).checkSSHClient)},
		{"ssh-keys", "SSH keys", with((*sysEnv).checkSSHKeys)},
		{"git", "Git signing and SSH", with((*sysEnv).checkGit)},
		{"tls-libs", "TLS libraries and system policy", with((*sysEnv).checkTLSLibs)},
		{"web-tls", "Web server TLS and certificates", with((*sysEnv).checkWebTLS)},
		{"gpg", "GPG keys", with((*sysEnv).checkGPG)},
	}
}
