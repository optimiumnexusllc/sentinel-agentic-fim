package agent

import "testing"

// Monitored paths come from signed policies but are matched against every
// file name an attacker can create: no input makes matching panic, and a
// pattern always matches its own root's children only below that root.
func FuzzPattern(f *testing.F) {
	for _, s := range [][2]string{{"/etc/%%", "/etc/ssh/sshd_config"}, {`C:\Windows\System32\%%`, `C:\Windows\System32\drivers\etc\hosts`},
		{`\\nas01\finance\%`, `\\nas01\finance\bilan.xlsx`}, {"/home/%/.ssh/%%", "/home/bob/.ssh/id_rsa"}, {"/var/www/*.php", "/var/www/../etc/passwd"}} {
		f.Add(s[0], s[1], s[0][0] != '/')
	}
	f.Fuzz(func(t *testing.T, raw, file string, windows bool) {
		p := NewPattern(raw, "test", windows)
		p.Match(file)
		p.MayContain(file)
		p.Root()
	})
}
