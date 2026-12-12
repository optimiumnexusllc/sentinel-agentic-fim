package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOracleAndMSJSON(t *testing.T) {
	out := "src\x1fBANK\x1fPROCEDURE PAY\x1f2\x1f  UPDATE accounts SET x = 1;\n" +
		"src\x1fBANK\x1fPROCEDURE PAY\x1f1\x1fPROCEDURE pay IS BEGIN\n" +
		"col\x1fBANK\x1fACCOUNTS\x1f1\x1fID NUMBER(22,10,0) NOT NULL\n" +
		"col\x1fBANK\x1fACCOUNTS\x1f2\x1fIBAN VARCHAR2(34,,)\n" +
		"user\x1f\x1fBANK\x1f0\x1fOPEN DEFAULT PASSWORD PWD 2026-01-01T00:00:00\n" +
		"tabgrant\x1fBANK\x1fACCOUNTS -> APP\x1f0\x1fSELECT, UPDATE\n"
	objs := parseOracle([]byte(out), "FREEPDB1")
	got := map[string]dbObj{}
	for _, o := range objs {
		got[o.key()] = o
	}
	if p := got["FREEPDB1/procedure/BANK.PAY"]; p.Def != "PROCEDURE pay IS BEGIN\n  UPDATE accounts SET x = 1;" {
		t.Fatalf("source réassemblée : %q", p.Def)
	}
	if tb := got["FREEPDB1/table/BANK.ACCOUNTS"]; !strings.Contains(tb.Def, "NOT NULL,\nIBAN") {
		t.Fatalf("colonnes : %q", tb.Def)
	}
	if got["FREEPDB1/role/.BANK"].Def == "" || got["FREEPDB1/grant/BANK.tab:ACCOUNTS -> APP"].Def != "SELECT, UPDATE" {
		t.Fatalf("comptes et privilèges : %v", got)
	}
	// SQL Server: FOR JSON split by sqlcmd at arbitrary places, values in UTF-16LE hex
	h := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			b.WriteString(strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(func() string {
				x := []byte{byte(r), byte(r >> 8)}
				return string("0123456789ABCDEF"[x[0]>>4]) + string("0123456789ABCDEF"[x[0]&15]) + string("0123456789ABCDEF"[x[1]>>4]) + string("0123456789ABCDEF"[x[1]&15])
			}(), ""), "")))
		}
		return b.String()
	}
	js := `[{"k":"` + h("procedure") + `","s":"` + h("dbo") + `","n":"` + h("usp_pay") + `","o":"` + h("dbo") + `","d":"` + h("CREATE PROCEDURE usp_pay AS\nSELECT 1 -- é") + `"}]`
	split := js[:37] + "\n" + js[37:90] + "   \r\n" + js[90:]
	ms, err := parseMSJSON([]byte(split+"\n"), "bank")
	if err != nil || len(ms) != 1 || ms[0].Def != "CREATE PROCEDURE usp_pay AS\nSELECT 1 -- é" || ms[0].Name != "usp_pay" {
		t.Fatalf("sqlcmd : %v %+v", err, ms)
	}
	if o, _ := parseMSJSON([]byte("NULL\n"), "x"); o != nil {
		t.Fatal("résultat vide")
	}
}

func TestDBValidation(t *testing.T) {
	a := &Agent{cfg: &Config{DataDir: t.TempDir(), CAFile: "/etc/sentinel-fim/ca.pem"}}
	ok := DBTarget{Name: "core", Engine: "postgres", OSUser: "postgres"}
	if err := a.validateDB(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []DBTarget{
		{Name: "x", Engine: "db2"},
		{Name: "../x", Engine: "mysql"},
		{Name: "x", Engine: "mysql", Host: "db.evil.example"},
		{Name: "x", Engine: "mysql", CredFile: "../../shadow"},
		{Name: "x", Engine: "mysql", User: "a;b"},
		{Name: "x", Engine: "postgres", Databases: []string{"a'b"}},
	} {
		if a.validateDB(bad) == nil {
			t.Errorf("cible acceptée : %+v", bad)
		}
	}
	a.cfg.DBHosts = []string{"db.evil.example"}
	if err := a.validateDB(DBTarget{Name: "x", Engine: "mysql", Host: "db.evil.example"}); err != nil {
		t.Fatalf("hôte autorisé localement refusé : %v", err)
	}
	// credentials file readable by others: refused
	d := filepath.Join(t.TempDir(), "db")
	os.MkdirAll(d, 0o700)
	a.cfg.CAFile = filepath.Join(filepath.Dir(d), "ca.pem")
	os.WriteFile(filepath.Join(d, "core.pw"), []byte("s3cret\n"), 0o644)
	if _, err := a.dbPassword(DBTarget{CredFile: "core.pw"}); err == nil {
		t.Fatal("fichier d'identifiants lisible par tous accepté")
	}
	os.Chmod(filepath.Join(d, "core.pw"), 0o600)
	if pw, err := a.dbPassword(DBTarget{CredFile: "core.pw"}); err != nil || pw != "s3cret" {
		t.Fatalf("mot de passe : %q %v", pw, err)
	}
}

func queued(a *Agent) []Event {
	a.qmu.Lock()
	defer a.qmu.Unlock()
	out := a.queue
	a.queue = nil
	return out
}

func findEv(evs []Event, suffix, action string) *Event {
	for i := range evs {
		if strings.HasSuffix(evs[i].Path, suffix) && evs[i].Action == action {
			return &evs[i]
		}
	}
	return nil
}

// Live test against local servers (CI: e2e-database; locally when present).
func TestDBLivePostgres(t *testing.T) {
	if os.Getenv("SAF_DB_LIVE") == "" {
		t.Skip("SAF_DB_LIVE non défini")
	}
	psql := func(sql string) {
		cmd := exec.Command("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c", sql)
		asOSUser(cmd, "postgres")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s : %v %s", sql, err, out)
		}
	}
	psql(`DROP DATABASE IF EXISTS saf_bank`)
	psql(`DROP ROLE IF EXISTS saf_app`)
	psql(`DROP ROLE IF EXISTS saf_intruder`)
	psql(`CREATE DATABASE saf_bank`)
	run := func(sql string) {
		cmd := exec.Command("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", "saf_bank", "-c", sql)
		asOSUser(cmd, "postgres")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s : %v %s", sql, err, out)
		}
	}
	run(`CREATE TABLE accounts(id int primary key, iban text not null, balance numeric default 0);
CREATE FUNCTION pay(a int, amount numeric) RETURNS void LANGUAGE sql AS $$ UPDATE accounts SET balance = balance - amount WHERE id = a $$;
CREATE ROLE saf_app LOGIN PASSWORD 'x';`)
	defer func() {
		psql(`DROP DATABASE IF EXISTS saf_bank`)
		psql(`DROP ROLE IF EXISTS saf_app`)
		psql(`DROP ROLE IF EXISTS saf_intruder`)
	}()
	a := &Agent{cfg: &Config{DataDir: t.TempDir(), CAFile: "/nonexistent/ca.pem"}, dbLast: map[string]time.Time{}, dbErrAt: map[string]time.Time{}}
	tg := DBTarget{Name: "core", Engine: "postgres", OSUser: "postgres", Databases: []string{"saf_bank"}}
	msg, err := a.snapshotDB(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(msg)
	if len(queued(a)) != 0 || !strings.Contains(msg, "référence établie") {
		t.Fatal("la première lecture doit être la référence, sans événement")
	}
	// skimming: the payment function now copies the amounts elsewhere; a
	// backdoor superuser and a new grant
	run(`CREATE TABLE skim(v numeric);
CREATE OR REPLACE FUNCTION pay(a int, amount numeric) RETURNS void LANGUAGE sql AS $$ UPDATE accounts SET balance = balance - amount WHERE id = a; INSERT INTO skim VALUES (amount) $$;
GRANT SELECT ON accounts TO saf_app; ALTER ROLE saf_app PASSWORD 'y';
CREATE ROLE saf_intruder SUPERUSER LOGIN;`)
	if _, err := a.snapshotDB(context.Background(), tg); err != nil {
		t.Fatal(err)
	}
	evs := queued(a)
	for _, e := range evs {
		t.Logf("%s %s %v", e.Action, e.Path, e.Changes)
	}
	f := findEv(evs, "/saf_bank/function/public.pay(a integer, amount numeric)", "modified")
	if f == nil || !strings.Contains(f.Content, "INSERT INTO skim") || strings.Contains(f.PrevContent, "skim") || f.PrevSHA == "" || f.Source != "db" {
		t.Fatalf("fonction modifiée : %+v", f)
	}
	if findEv(evs, "/saf_bank/table/public.skim", "created") == nil || findEv(evs, "/saf_bank/grant/public.accounts", "created") == nil {
		t.Fatal("table ou privilège non détecté")
	}
	if r := findEv(evs, "/role/saf_intruder", "created"); r == nil || !strings.Contains(r.Content, "SUPERUSER") {
		t.Fatalf("rôle superutilisateur : %+v", r)
	}
	if c := findEv(evs, "/credential/saf_app", "modified"); c == nil || c.Content != "" || c.PrevContent != "" {
		t.Fatalf("changement de mot de passe (empreinte seule) : %+v", c)
	}
	run(`DROP FUNCTION pay(int, numeric)`)
	a.snapshotDB(context.Background(), tg)
	if d := findEv(queued(a), "/saf_bank/function/public.pay(a integer, amount numeric)", "deleted"); d == nil || !strings.Contains(d.PrevContent, "skim") {
		t.Fatalf("suppression : %+v", d)
	}
}

func TestDBLiveMySQL(t *testing.T) {
	if os.Getenv("SAF_DB_LIVE") == "" {
		t.Skip("SAF_DB_LIVE non défini")
	}
	my := func(sql string) {
		cmd := exec.Command("mysql", "--no-defaults")
		cmd.Stdin = strings.NewReader(sql)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s : %v %s", sql, err, out)
		}
	}
	my(`DROP DATABASE IF EXISTS saf_bank; CREATE DATABASE saf_bank; USE saf_bank;
CREATE TABLE accounts(id int primary key, iban varchar(34) not null, balance decimal(12,2) default 0);
CREATE PROCEDURE pay(IN a INT, IN amount DECIMAL(12,2)) UPDATE accounts SET balance = balance - amount WHERE id = a;
DROP USER IF EXISTS 'saf_app'@'localhost'; CREATE USER 'saf_app'@'localhost' IDENTIFIED BY 'Xx-123456';`)
	defer my(`DROP DATABASE IF EXISTS saf_bank; DROP USER IF EXISTS 'saf_app'@'localhost'`)
	a := &Agent{cfg: &Config{DataDir: t.TempDir(), CAFile: "/nonexistent/ca.pem"}, dbLast: map[string]time.Time{}, dbErrAt: map[string]time.Time{}}
	tg := DBTarget{Name: "cards", Engine: "mysql", OSUser: "root", Databases: []string{"saf_bank"}}
	msg, err := a.snapshotDB(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(msg)
	my(`USE saf_bank; DROP PROCEDURE pay;
DELIMITER //
CREATE PROCEDURE pay(IN a INT, IN amount DECIMAL(12,2)) BEGIN UPDATE accounts SET balance = balance - amount WHERE id = a; SELECT iban INTO OUTFILE '/tmp/x' FROM accounts; END//
DELIMITER ;
GRANT SELECT ON saf_bank.accounts TO 'saf_app'@'localhost'; ALTER USER 'saf_app'@'localhost' IDENTIFIED BY 'Yy-654321';
CREATE TRIGGER t_skim AFTER UPDATE ON accounts FOR EACH ROW SET @x = NEW.iban;`)
	if _, err := a.snapshotDB(context.Background(), tg); err != nil {
		t.Fatal(err)
	}
	evs := queued(a)
	for _, e := range evs {
		t.Logf("%s %s %v", e.Action, e.Path, e.Changes)
	}
	if p := findEv(evs, "/procedure/saf_bank.pay", "modified"); p == nil || !strings.Contains(p.Content, "OUTFILE") {
		t.Fatalf("procédure modifiée : %+v", p)
	}
	if findEv(evs, "/trigger/saf_bank.accounts.t_skim", "created") == nil || findEv(evs, "/grant/saf_bank.accounts.'saf_app'@'localhost'", "created") == nil {
		t.Fatal("déclencheur ou privilège non détecté")
	}
	if findEv(evs, "/credential/saf_app@localhost", "modified") == nil {
		t.Fatal("changement de mot de passe non détecté")
	}
}
