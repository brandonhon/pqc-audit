package audit

import "context"

// LocalChecks audits this machine. The checks share one view of the system,
// gathered when the first one runs, and run in order: the SSH client check
// records which keys each Host uses before the SSH keys check reports them.
func LocalChecks(opts LocalOptions) []Check {
	var e *sysEnv
	with := func(f func(*sysEnv, context.Context, *Reporter)) func(context.Context, *Reporter) {
		return func(ctx context.Context, r *Reporter) {
			if e == nil {
				e = newSysEnv(ctx, opts)
			}
			f(e, ctx, r)
		}
	}
	checks := []Check{
		{"ssh-version", "OpenSSH version", with((*sysEnv).checkVersions)},
		{"ssh-server", "SSH server settings", with((*sysEnv).checkSSHServer)},
		{"ssh-client", "SSH client settings", with((*sysEnv).checkSSHClient)},
		{"ssh-keys", "SSH keys and known hosts", with((*sysEnv).checkSSHKeys)},
		{"git", "Git repositories and signing", with((*sysEnv).checkGit)},
	}
	if opts.GitRemotes {
		checks = append(checks, Check{"git-remotes", "Git servers", with((*sysEnv).checkGitRemotes)})
	}
	return append(checks,
		Check{"tls-libs", "TLS libraries and runtimes", with((*sysEnv).checkTLSLibs)},
		Check{"server-tls", "Server TLS settings", with((*sysEnv).checkServerTLS)},
		Check{"services", "Listening TLS services", with((*sysEnv).checkServices)},
		Check{"vpn", "VPN and IPsec", with((*sysEnv).checkVPN)},
		Check{"certs", "Certificates and keys on disk", with((*sysEnv).checkCertsOnDisk)},
		Check{"signing", "Package and firmware signing", with((*sysEnv).checkSigning)},
		Check{"gpg", "GPG keys", with((*sysEnv).checkGPG)},
		Check{"age", "age and SOPS encryption keys", with((*sysEnv).checkAge)},
		Check{"kerberos", "Kerberos", with((*sysEnv).checkKerberos)},
	)
}
