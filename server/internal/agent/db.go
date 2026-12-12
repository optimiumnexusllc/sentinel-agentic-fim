// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: database integrity.
//
// The agent reads the catalog of the databases of its host (schemas, tables,
// views, procedures, functions, triggers, roles, privileges) with the vendor
// client (psql, mysql, sqlcmd, sqlplus) and reports every change with the
// previous and new definition, so that the console shows the difference of a
// stored procedure like the difference of a file.
//
// Security: the server only sends connection parameters (validated here). The
// SQL is part of the agent; passwords stay on the host, in files of the
// agent's credentials directory, never in the policy. Only local databases are
// read unless the local configuration allows other hosts (db_hosts).

package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// DBTarget is a database to monitor (signed policy).
type DBTarget struct {
	Name            string   `json:"name"`
	Engine          string   `json:"engine"` // postgres | mysql | mssql | oracle
	Host            string   `json:"host,omitempty"`
	Port            int      `json:"port,omitempty"`
	Databases       []string `json:"databases,omitempty"` // empty: every user database
	User            string   `json:"user,omitempty"`
	CredFile        string   `json:"cred_file,omitempty"` // file name in the agent's credentials directory
	OSUser          string   `json:"os_user,omitempty"`   // Linux: run the client as this account (peer / socket authentication)
	Integrated      bool     `json:"integrated,omitempty"`
	TrustCert       bool     `json:"trust_cert,omitempty"` // SQL Server: accept a self-signed server certificate
	Service         string   `json:"service,omitempty"`    // Oracle service name
	IntervalMinutes int      `json:"interval_minutes,omitempty"`
}

type dbObj struct {
	Kind   string `json:"k"`
	DB     string `json:"db"`
	Schema string `json:"s"`
	Name   string `json:"n"`
	Owner  string `json:"o,omitempty"`
	Def    string `json:"d,omitempty"`
}

func (o dbObj) key() string { return o.DB + "/" + o.Kind + "/" + o.Schema + "." + o.Name }

func (o dbObj) sum() string {
	h := sha256.Sum256([]byte(o.Owner + "\x00" + o.Def))
	return hex.EncodeToString(h[:])
}

// secretKinds never leave the host as content (fingerprints only).
var secretKinds = map[string]bool{"credential": true}

var (
	reDBName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reDBIdent = regexp.MustCompile(`^[A-Za-z0-9_.$#@ -]{1,128}$`)
	reDBHost  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,253}$`)
)

func (a *Agent) dbCredDir() string { return filepath.Join(filepath.Dir(a.cfg.CAFile), "db") }

func isLocalHost(h string) bool {
	if h == "" || strings.EqualFold(h, "localhost") || strings.HasPrefix(h, "/") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	if hn, _ := os.Hostname(); strings.EqualFold(h, hn) || strings.EqualFold(strings.Split(h, ".")[0], strings.Split(hn, ".")[0]) {
		return true
	}
	return false
}

// validate checks a target received from the server.
func (a *Agent) validateDB(t DBTarget) error {
	switch {
	case !reDBName.MatchString(t.Name):
		return errors.New("nom invalide")
	case t.Engine != "postgres" && t.Engine != "mysql" && t.Engine != "mssql" && t.Engine != "oracle":
		return errors.New("moteur inconnu")
	case t.Host != "" && !reDBHost.MatchString(t.Host) && !(strings.HasPrefix(t.Host, "/") && !strings.Contains(t.Host, "..")):
		return errors.New("hôte invalide")
	case t.Port < 0 || t.Port > 65535:
		return errors.New("port invalide")
	case t.User != "" && !reDBIdent.MatchString(t.User), t.OSUser != "" && !reDBIdent.MatchString(t.OSUser), t.Service != "" && !reDBIdent.MatchString(t.Service):
		return errors.New("identifiant invalide")
	case t.CredFile != "" && (!reDBName.MatchString(t.CredFile) || strings.Contains(t.CredFile, "..")):
		return errors.New("fichier d'identifiants invalide (nom simple du répertoire " + a.dbCredDir() + ")")
	}
	for _, d := range t.Databases {
		if !reDBIdent.MatchString(d) {
			return errors.New("base invalide : " + d)
		}
	}
	if !isLocalHost(t.Host) {
		allowed := false
		for _, h := range a.cfg.DBHosts {
			allowed = allowed || strings.EqualFold(h, t.Host)
		}
		if !allowed {
			return fmt.Errorf("hôte distant %s non autorisé par la configuration locale de l'agent (db_hosts)", t.Host)
		}
	}
	if t.OSUser != "" && runtime.GOOS != "linux" {
		return errors.New("os_user : Linux uniquement")
	}
	return nil
}

// password reads the credentials file (first line), refusing a file readable
// by other accounts.
func (a *Agent) dbPassword(t DBTarget) (string, error) {
	if t.CredFile == "" {
		return "", nil
	}
	p := filepath.Join(a.dbCredDir(), t.CredFile)
	fi, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("fichier d'identifiants %s : %v", p, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("fichier d'identifiants %s lisible par d'autres comptes (chmod 600)", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimRight(line, "\r"), nil
}

// findClient locates a vendor client in standard places (never a path
// chosen by the server).
func findClient(names []string, extra []string) (string, error) {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	for _, g := range extra {
		m, _ := filepath.Glob(g)
		sort.Sort(sort.Reverse(sort.StringSlice(m)))
		for _, p := range m {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("client %s introuvable", names[0])
}

// runClient runs a vendor client with a minimal environment.
func runClient(ctx context.Context, t DBTarget, bin string, args []string, env []string, stdin string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	base := []string{"PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "NLS_LANG=AMERICAN_AMERICA.AL32UTF8"}
	for _, k := range []string{"SystemRoot", "ProgramData", "TEMP", "TMP", "ORACLE_HOME", "TNS_ADMIN", "LD_LIBRARY_PATH", "ODBCSYSINI"} {
		if v := os.Getenv(k); v != "" {
			base = append(base, k+"="+v)
		}
	}
	cmd.Env = append(base, env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if err := asOSUser(cmd, t.OSUser); err != nil {
		return nil, err
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return nil, fmt.Errorf("%s : %v %s", filepath.Base(bin), err, msg)
	}
	return out.Bytes(), nil
}

func unhex(s string) string {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return string(b)
}

// parseHexRows reads lines of 5 hex fields separated by tabs.
func parseHexRows(out []byte, db string, decode func(string) string) []dbObj {
	var objs []dbObj
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) != 5 {
			continue
		}
		o := dbObj{Kind: decode(f[0]), DB: db, Schema: decode(f[1]), Name: decode(f[2]), Owner: decode(f[3]), Def: decode(f[4])}
		if o.Kind != "" {
			objs = append(objs, o)
		}
	}
	return objs
}

// ---------------------------------------------------------------- PostgreSQL

const pgDatabases = `SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1`

const pgCatalog = `SELECT encode(convert_to(k,'UTF8'),'hex'), encode(convert_to(coalesce(s,''),'UTF8'),'hex'), encode(convert_to(coalesce(n,''),'UTF8'),'hex'),
 encode(convert_to(coalesce(o,''),'UTF8'),'hex'), encode(convert_to(coalesce(d,''),'UTF8'),'hex') FROM (
SELECT 'schema' k, nspname s, '' n, pg_get_userbyid(nspowner) o, coalesce(nspacl::text,'') d FROM pg_namespace
 WHERE nspname NOT IN ('pg_catalog','information_schema') AND nspname !~ '^pg_(toast|temp)'
UNION ALL
SELECT CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'matview' WHEN 'f' THEN 'foreign_table' ELSE 'table' END, n.nspname, c.relname, pg_get_userbyid(c.relowner),
 CASE WHEN c.relkind IN ('v','m') THEN pg_get_viewdef(c.oid) ELSE
  coalesce((SELECT string_agg(quote_ident(a.attname)||' '||format_type(a.atttypid,a.atttypmod)||CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE '' END
   ||coalesce(' DEFAULT '||pg_get_expr(ad.adbin, ad.adrelid),''), E',\n' ORDER BY a.attnum)
   FROM pg_attribute a LEFT JOIN pg_attrdef ad ON ad.adrelid=a.attrelid AND ad.adnum=a.attnum WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),'')
  ||coalesce(E'\n-- contraintes\n'||(SELECT string_agg(quote_ident(conname)||' '||pg_get_constraintdef(oid), E'\n' ORDER BY conname) FROM pg_constraint WHERE conrelid=c.oid),'')
  ||CASE WHEN c.relrowsecurity THEN E'\n-- ROW LEVEL SECURITY' ELSE '' END END
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_(toast|temp)'
UNION ALL
SELECT 'grant', n.nspname, c.relname, '', c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relacl IS NOT NULL AND c.relkind IN ('r','p','v','m','f','S') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_(toast|temp)'
UNION ALL
SELECT CASE p.prokind WHEN 'p' THEN 'procedure' ELSE 'function' END, n.nspname, p.proname||'('||pg_get_function_identity_arguments(p.oid)||')', pg_get_userbyid(p.proowner),
 pg_get_functiondef(p.oid)||coalesce(E'\n-- acl '||p.proacl::text,'')
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE p.prokind IN ('f','p','w') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_(toast|temp)'
  AND NOT EXISTS (SELECT 1 FROM pg_depend dp WHERE dp.classid='pg_proc'::regclass AND dp.objid=p.oid AND dp.deptype='e')
UNION ALL
SELECT 'trigger', n.nspname, c.relname||'.'||t.tgname, '', pg_get_triggerdef(t.oid)||' -- '||t.tgenabled::text
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal
UNION ALL
SELECT 'extension', '', extname, pg_get_userbyid(extowner), extversion FROM pg_extension
UNION ALL
SELECT 'event_trigger', '', evtname, pg_get_userbyid(evtowner), evtevent||' '||evtenabled::text||' '||evtfoid::regproc::text FROM pg_event_trigger
) x`

const pgCluster = `SELECT encode(convert_to(k,'UTF8'),'hex'), '', encode(convert_to(n,'UTF8'),'hex'), '', encode(convert_to(coalesce(d,''),'UTF8'),'hex') FROM (
SELECT 'role' k, rolname n, concat_ws(' ', CASE WHEN rolsuper THEN 'SUPERUSER' END, CASE WHEN rolcreaterole THEN 'CREATEROLE' END, CASE WHEN rolcreatedb THEN 'CREATEDB' END,
 CASE WHEN rolcanlogin THEN 'LOGIN' END, CASE WHEN rolreplication THEN 'REPLICATION' END, CASE WHEN rolbypassrls THEN 'BYPASSRLS' END,
 'VALID UNTIL '||rolvaliduntil::text, 'MEMBER OF '||(SELECT string_agg(b.rolname, ',' ORDER BY b.rolname) FROM pg_auth_members m JOIN pg_roles b ON b.oid=m.roleid WHERE m.member=r.oid),
 'CONFIG '||array_to_string(rolconfig, ',')) d
 FROM pg_roles r WHERE rolname !~ '^pg_'
UNION ALL
SELECT 'database', datname, concat_ws(' ', 'OWNER '||pg_get_userbyid(datdba), 'ACL '||datacl::text, 'CONNLIMIT '||datconnlimit) FROM pg_database WHERE NOT datistemplate
) x`

const pgCredentials = `SELECT encode(convert_to('credential','UTF8'),'hex'), '', encode(convert_to(rolname,'UTF8'),'hex'), '', encode(convert_to(md5(coalesce(rolpassword,'')),'UTF8'),'hex') FROM pg_authid WHERE rolname !~ '^pg_'`

func (a *Agent) snapPostgres(ctx context.Context, t DBTarget) ([]dbObj, []string, error) {
	bin, err := findClient([]string{"psql"}, []string{"/usr/lib/postgresql/*/bin/psql", "/usr/pgsql-*/bin/psql", `C:\Program Files\PostgreSQL\*\bin\psql.exe`})
	if err != nil {
		return nil, nil, err
	}
	pw, err := a.dbPassword(t)
	if err != nil {
		return nil, nil, err
	}
	var env []string
	if pw != "" {
		env = append(env, "PGPASSWORD="+pw)
	}
	env = append(env, "PGCONNECT_TIMEOUT=15", "PGAPPNAME=sentinel-fim-agent")
	args := func(db, sql string) []string {
		a := []string{"-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql}
		if t.Host != "" {
			a = append(a, "-h", t.Host)
		}
		if t.Port > 0 {
			a = append(a, "-p", strconv.Itoa(t.Port))
		}
		if t.User != "" {
			a = append(a, "-U", t.User)
		}
		return a
	}
	dbs := t.Databases
	first := "postgres"
	if len(dbs) > 0 {
		first = dbs[0]
	}
	if len(dbs) == 0 {
		out, err := runClient(ctx, t, bin, args(first, pgDatabases), env, "")
		if err != nil {
			return nil, nil, err
		}
		for _, l := range strings.Split(string(out), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				dbs = append(dbs, l)
			}
		}
	}
	var objs []dbObj
	var warn []string
	out, err := runClient(ctx, t, bin, args(first, pgCluster), env, "")
	if err != nil {
		return nil, nil, err
	}
	objs = append(objs, parseHexRows(out, "", unhex)...)
	if out, err := runClient(ctx, t, bin, args(first, pgCredentials), env, ""); err == nil {
		objs = append(objs, parseHexRows(out, "", unhex)...)
	} else {
		warn = append(warn, "changements de mot de passe non suivis (accès à pg_authid réservé au superutilisateur)")
	}
	for _, db := range dbs {
		out, err := runClient(ctx, t, bin, args(db, pgCatalog), env, "")
		if err != nil {
			warn = append(warn, db+" : "+err.Error())
			continue
		}
		objs = append(objs, parseHexRows(out, db, unhex)...)
	}
	return objs, warn, nil
}

// ---------------------------------------------------------------- MySQL / MariaDB

const myExcluded = `('mysql','information_schema','performance_schema','sys')`

var myCatalog = `SET SESSION group_concat_max_len = 67108864;
SELECT HEX(k), HEX(s), HEX(n), HEX(o), HEX(d) FROM (
SELECT 'schema' AS k, SCHEMA_NAME AS s, '' AS n, '' AS o, CONCAT(DEFAULT_CHARACTER_SET_NAME,' ',DEFAULT_COLLATION_NAME) AS d FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ` + myExcluded + `
UNION ALL
SELECT 'table', c.TABLE_SCHEMA, c.TABLE_NAME, '', GROUP_CONCAT(CONCAT(c.COLUMN_NAME,' ',c.COLUMN_TYPE,IF(c.IS_NULLABLE='NO',' NOT NULL',''),IFNULL(CONCAT(' DEFAULT ',c.COLUMN_DEFAULT),''),IF(c.EXTRA<>'',CONCAT(' ',c.EXTRA),'')) ORDER BY c.ORDINAL_POSITION SEPARATOR ',\n')
 FROM information_schema.COLUMNS c JOIN information_schema.TABLES t ON t.TABLE_SCHEMA=c.TABLE_SCHEMA AND t.TABLE_NAME=c.TABLE_NAME AND t.TABLE_TYPE='BASE TABLE'
 WHERE c.TABLE_SCHEMA NOT IN ` + myExcluded + ` GROUP BY c.TABLE_SCHEMA, c.TABLE_NAME
UNION ALL
SELECT 'view', TABLE_SCHEMA, TABLE_NAME, DEFINER, CONCAT(VIEW_DEFINITION,'\n-- SQL SECURITY ',SECURITY_TYPE) FROM information_schema.VIEWS WHERE TABLE_SCHEMA NOT IN ` + myExcluded + `
UNION ALL
SELECT LOWER(ROUTINE_TYPE), ROUTINE_SCHEMA, ROUTINE_NAME, DEFINER, CONCAT(IFNULL(ROUTINE_DEFINITION,''),'\n-- SQL SECURITY ',SECURITY_TYPE) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA NOT IN ` + myExcluded + `
UNION ALL
SELECT 'trigger', TRIGGER_SCHEMA, CONCAT(EVENT_OBJECT_TABLE,'.',TRIGGER_NAME), DEFINER, CONCAT(ACTION_TIMING,' ',EVENT_MANIPULATION,' ON ',EVENT_OBJECT_TABLE,'\n',ACTION_STATEMENT) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ` + myExcluded + `
UNION ALL
SELECT 'event', EVENT_SCHEMA, EVENT_NAME, DEFINER, CONCAT(IFNULL(EVENT_DEFINITION,''),'\n-- ',STATUS,' ',IFNULL(INTERVAL_VALUE,''),' ',IFNULL(INTERVAL_FIELD,'')) FROM information_schema.EVENTS WHERE EVENT_SCHEMA NOT IN ` + myExcluded + `
UNION ALL
SELECT 'grant', '', GRANTEE, '', GROUP_CONCAT(CONCAT(PRIVILEGE_TYPE,IF(IS_GRANTABLE='YES',' WITH GRANT OPTION','')) ORDER BY PRIVILEGE_TYPE SEPARATOR ', ') FROM information_schema.USER_PRIVILEGES GROUP BY GRANTEE
UNION ALL
SELECT 'grant', TABLE_SCHEMA, GRANTEE, '', GROUP_CONCAT(CONCAT(PRIVILEGE_TYPE,IF(IS_GRANTABLE='YES',' WITH GRANT OPTION','')) ORDER BY PRIVILEGE_TYPE SEPARATOR ', ') FROM information_schema.SCHEMA_PRIVILEGES GROUP BY TABLE_SCHEMA, GRANTEE
UNION ALL
SELECT 'grant', CONCAT(TABLE_SCHEMA,'.',TABLE_NAME), GRANTEE, '', GROUP_CONCAT(CONCAT(PRIVILEGE_TYPE,IF(IS_GRANTABLE='YES',' WITH GRANT OPTION','')) ORDER BY PRIVILEGE_TYPE SEPARATOR ', ') FROM information_schema.TABLE_PRIVILEGES GROUP BY TABLE_SCHEMA, TABLE_NAME, GRANTEE
) x;`

const myCredentials = `SELECT HEX('credential'), '', HEX(CONCAT(User,'@',Host)), '', HEX(SHA2(CONCAT(IFNULL(plugin,''),':',IFNULL(authentication_string,'')),256)) FROM mysql.user;`

func (a *Agent) snapMySQL(ctx context.Context, t DBTarget) ([]dbObj, []string, error) {
	bin, err := findClient([]string{"mysql", "mariadb"}, []string{`C:\Program Files\MySQL\MySQL Server *\bin\mysql.exe`, `C:\Program Files\MariaDB *\bin\mysql.exe`})
	if err != nil {
		return nil, nil, err
	}
	pw, err := a.dbPassword(t)
	if err != nil {
		return nil, nil, err
	}
	var env []string
	if pw != "" {
		env = append(env, "MYSQL_PWD="+pw)
	}
	args := []string{"--no-defaults", "-N", "-B", "--connect-timeout=15"}
	switch {
	case strings.HasPrefix(t.Host, "/"):
		args = append(args, "--socket="+t.Host)
	case t.Host != "":
		args = append(args, "-h", t.Host)
	}
	if t.Port > 0 {
		args = append(args, "-P", strconv.Itoa(t.Port), "--protocol=TCP")
	}
	if t.User != "" {
		args = append(args, "-u", t.User)
	}
	out, err := runClient(ctx, t, bin, append(args, "-e", myCatalog), env, "")
	if err != nil {
		return nil, nil, err
	}
	objs := parseHexRows(out, "", unhex)
	if len(t.Databases) > 0 {
		keep := objs[:0]
		for _, o := range objs {
			db := o.Schema
			if o.Kind == "schema" {
				db = o.Schema
			}
			if o.Kind == "grant" && o.Schema == "" {
				keep = append(keep, o)
				continue
			}
			for _, d := range t.Databases {
				if strings.EqualFold(strings.Split(db, ".")[0], d) {
					keep = append(keep, o)
				}
			}
		}
		objs = keep
	}
	var warn []string
	if out, err := runClient(ctx, t, bin, append(args, "-e", myCredentials), env, ""); err == nil {
		objs = append(objs, parseHexRows(out, "", unhex)...)
	} else {
		warn = append(warn, "changements de mot de passe non suivis (lecture de mysql.user refusée)")
	}
	return objs, warn, nil
}

// ---------------------------------------------------------------- SQL Server

// Every value is hexadecimal (UTF-16LE) inside FOR JSON: the output has no
// space, so the lines that sqlcmd cuts can be joined back safely.
const msDatabases = `SET NOCOUNT ON; SELECT (SELECT CONVERT(varchar(max), CONVERT(varbinary(max), CONVERT(nvarchar(256), name)), 2) AS n FROM sys.databases WHERE database_id > 4 AND state = 0 AND name NOT IN ('rdsadmin','SSISDB') FOR JSON PATH) AS j`

const msHex = `CONVERT(varchar(max), CONVERT(varbinary(max), CONVERT(nvarchar(max), %s)), 2)`

var msSelect = `SET NOCOUNT ON; SELECT (SELECT ` + fmt.Sprintf(msHex, "k") + ` AS k, ` + fmt.Sprintf(msHex, "s") + ` AS s, ` + fmt.Sprintf(msHex, "n") + ` AS n, ` + fmt.Sprintf(msHex, "o") + ` AS o, ` + fmt.Sprintf(msHex, "d") + ` AS d FROM (%s) x FOR JSON PATH) AS j`

const msCatalog = `
SELECT N'schema' AS k, s.name AS s, N'' AS n, ISNULL(USER_NAME(s.principal_id), N'') AS o, N'' AS d FROM sys.schemas s WHERE s.schema_id BETWEEN 5 AND 16383
UNION ALL
SELECT CASE o.type WHEN 'P' THEN N'procedure' WHEN 'V' THEN N'view' WHEN 'TR' THEN N'trigger' ELSE N'function' END, SCHEMA_NAME(o.schema_id), o.name,
 ISNULL(USER_NAME(o.principal_id), N''), ISNULL(m.definition, N'') + CASE WHEN m.execute_as_principal_id IS NOT NULL THEN NCHAR(10) + N'-- EXECUTE AS ' + ISNULL(USER_NAME(m.execute_as_principal_id), N'OWNER') ELSE N'' END
 FROM sys.objects o JOIN sys.sql_modules m ON m.object_id = o.object_id WHERE o.is_ms_shipped = 0
UNION ALL
SELECT N'table', SCHEMA_NAME(t.schema_id), t.name, N'', ISNULL((SELECT STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(c.name) + N' ' + TYPE_NAME(c.user_type_id) + N'(' + CONVERT(nvarchar(10), c.max_length) + N',' + CONVERT(nvarchar(10), c.precision) + N',' + CONVERT(nvarchar(10), c.scale) + N')' + CASE WHEN c.is_nullable = 0 THEN N' NOT NULL' ELSE N'' END), N',' + NCHAR(10)) WITHIN GROUP (ORDER BY c.column_id) FROM sys.columns c WHERE c.object_id = t.object_id), N'')
 FROM sys.tables t WHERE t.is_ms_shipped = 0
UNION ALL
SELECT N'principal', N'', dp.name, N'', dp.type_desc + N' ' + ISNULL(dp.authentication_type_desc, N'') + ISNULL(N' MEMBER OF ' + (SELECT STRING_AGG(r.name, N',') WITHIN GROUP (ORDER BY r.name) FROM sys.database_role_members rm JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id WHERE rm.member_principal_id = dp.principal_id), N'')
 FROM sys.database_principals dp WHERE dp.principal_id > 4 AND dp.is_fixed_role = 0 AND dp.name NOT LIKE N'##%'
UNION ALL
SELECT N'grant', ISNULL(OBJECT_SCHEMA_NAME(p.major_id), N''), ISNULL(OBJECT_NAME(p.major_id), p.class_desc) + N' -> ' + USER_NAME(p.grantee_principal_id), N'',
 STRING_AGG(p.state_desc + N' ' + p.permission_name, N', ') WITHIN GROUP (ORDER BY p.permission_name)
 FROM sys.database_permissions p WHERE p.grantee_principal_id > 4 AND NOT (p.class = 0 AND p.permission_name = N'CONNECT')
 GROUP BY p.major_id, p.class_desc, p.grantee_principal_id`

const msServer = `
SELECT N'login' AS k, N'' AS s, sp.name AS n, N'' AS o, sp.type_desc + CASE WHEN sp.is_disabled = 1 THEN N' DISABLED' ELSE N'' END + ISNULL(N' DEFAULT_DB ' + sp.default_database_name, N'')
 + ISNULL(N' MEMBER OF ' + (SELECT STRING_AGG(r.name, N',') WITHIN GROUP (ORDER BY r.name) FROM sys.server_role_members rm JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id WHERE rm.member_principal_id = sp.principal_id), N'') AS d
 FROM sys.server_principals sp WHERE sp.type IN ('S','U','G','R') AND sp.name NOT LIKE N'##%' AND sp.name NOT LIKE N'NT SERVICE\%'
UNION ALL
SELECT N'grant', N'', N'SERVER -> ' + SUSER_NAME(p.grantee_principal_id), N'', STRING_AGG(p.state_desc + N' ' + p.permission_name, N', ') WITHIN GROUP (ORDER BY p.permission_name)
 FROM sys.server_permissions p WHERE p.grantee_principal_id > 10 AND SUSER_NAME(p.grantee_principal_id) NOT LIKE N'##%' GROUP BY p.grantee_principal_id`

const msCredentials = `SELECT N'credential' AS k, N'' AS s, name AS n, N'' AS o, CONVERT(nvarchar(max), HASHBYTES('SHA2_256', password_hash), 2) AS d FROM sys.sql_logins WHERE name NOT LIKE N'##%'`

func decodeUTF16Hex(s string) string {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b)%2 != 0 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

func parseMSJSON(out []byte, db string) ([]dbObj, error) {
	compact := strings.Join(strings.Fields(string(out)), "")
	if compact == "" || compact == "NULL" {
		return nil, nil
	}
	i := strings.Index(compact, "[")
	if i < 0 {
		return nil, fmt.Errorf("réponse inattendue de sqlcmd : %.120s", compact)
	}
	var rows []map[string]string
	if err := json.Unmarshal([]byte(compact[i:]), &rows); err != nil {
		return nil, fmt.Errorf("réponse de sqlcmd illisible : %v", err)
	}
	var objs []dbObj
	for _, r := range rows {
		o := dbObj{Kind: decodeUTF16Hex(r["k"]), DB: db, Schema: decodeUTF16Hex(r["s"]), Name: decodeUTF16Hex(r["n"]), Owner: decodeUTF16Hex(r["o"]), Def: decodeUTF16Hex(r["d"])}
		if r["n"] != "" && o.Kind == "" { // database list
			o.Name = decodeUTF16Hex(r["n"])
		}
		objs = append(objs, o)
	}
	return objs, nil
}

func (a *Agent) snapMSSQL(ctx context.Context, t DBTarget) ([]dbObj, []string, error) {
	bin, err := findClient([]string{"sqlcmd"}, []string{"/opt/mssql-tools18/bin/sqlcmd", "/opt/mssql-tools/bin/sqlcmd", `C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\*\Tools\Binn\SQLCMD.EXE`, `C:\Program Files\SqlCmd\sqlcmd.exe`})
	if err != nil {
		return nil, nil, err
	}
	pw, err := a.dbPassword(t)
	if err != nil {
		return nil, nil, err
	}
	srv := nz(t.Host, "localhost")
	if t.Port > 0 {
		srv += "," + strconv.Itoa(t.Port)
	}
	var env []string
	// -y 0: no truncation of long values (incompatible with -h -1: the
	// header line is skipped by the parser, which starts at the JSON)
	base := []string{"-S", srv, "-b", "-y", "0", "-w", "65535", "-l", "15"}
	switch {
	case t.Integrated || t.User == "":
		base = append(base, "-E")
	default:
		base = append(base, "-U", t.User)
		env = append(env, "SQLCMDPASSWORD="+pw)
	}
	if t.TrustCert {
		base = append(base, "-C")
	}
	q := func(db, sql string) ([]dbObj, error) {
		out, err := runClient(ctx, t, bin, append(append([]string{}, base...), "-d", db, "-Q", sql), env, "")
		if err != nil {
			return nil, err
		}
		return parseMSJSON(out, db)
	}
	dbs := t.Databases
	if len(dbs) == 0 {
		list, err := q("master", msDatabases)
		if err != nil {
			return nil, nil, err
		}
		for _, o := range list {
			dbs = append(dbs, o.Name)
		}
	}
	objs, err := q("master", fmt.Sprintf(msSelect, msServer))
	if err != nil {
		return nil, nil, err
	}
	var warn []string
	if c, err := q("master", fmt.Sprintf(msSelect, msCredentials)); err == nil {
		objs = append(objs, c...)
	} else {
		warn = append(warn, "changements de mot de passe non suivis (CONTROL SERVER requis)")
	}
	for i := range objs {
		objs[i].DB = ""
	}
	for _, db := range dbs {
		o, err := q(db, fmt.Sprintf(msSelect, msCatalog))
		if err != nil {
			warn = append(warn, db+" : "+err.Error())
			continue
		}
		objs = append(objs, o...)
	}
	return objs, warn, nil
}

// ---------------------------------------------------------------- Oracle

// sqlplus prints one row per line, fields separated by the unit separator;
// source lines (ALL_SOURCE) and columns are reassembled by the agent.
const oraScript = `SET PAGESIZE 0 FEEDBACK OFF HEADING OFF VERIFY OFF ECHO OFF TERMOUT ON LINESIZE 32767 TRIMSPOOL ON TRIMOUT ON TAB OFF LONG 32767 SERVEROUTPUT OFF
WHENEVER SQLERROR EXIT SQL.SQLCODE
SELECT 'src'||CHR(31)||owner||CHR(31)||type||' '||name||CHR(31)||line||CHR(31)||REPLACE(REPLACE(text, CHR(10)), CHR(13)) FROM all_source
 WHERE owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N') ORDER BY owner, type, name, line;
SELECT 'col'||CHR(31)||owner||CHR(31)||table_name||CHR(31)||column_id||CHR(31)||column_name||' '||data_type||'('||data_length||','||data_precision||','||data_scale||')'||DECODE(nullable,'N',' NOT NULL','')
 FROM all_tab_columns WHERE owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N') AND table_name NOT LIKE 'BIN$%' ORDER BY owner, table_name, column_id;
SELECT 'view'||CHR(31)||owner||CHR(31)||view_name||CHR(31)||'0'||CHR(31)||text_length||' '||REPLACE(REPLACE(text_vc, CHR(10), ' '), CHR(13)) FROM all_views
 WHERE owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N');
WHENEVER SQLERROR CONTINUE
SELECT 'user'||CHR(31)||''||CHR(31)||username||CHR(31)||'0'||CHR(31)||account_status||' '||profile||' '||authentication_type||' PWD '||TO_CHAR(password_change_date, 'YYYY-MM-DD"T"HH24:MI:SS') FROM dba_users WHERE oracle_maintained = 'N';
SELECT 'sysgrant'||CHR(31)||''||CHR(31)||grantee||CHR(31)||'0'||CHR(31)||LISTAGG(privilege||DECODE(admin_option,'YES',' WITH ADMIN',''), ', ' ON OVERFLOW TRUNCATE) WITHIN GROUP (ORDER BY privilege) FROM dba_sys_privs
 WHERE grantee IN (SELECT username FROM dba_users WHERE oracle_maintained = 'N') OR grantee IN (SELECT role FROM dba_roles WHERE oracle_maintained = 'N') GROUP BY grantee;
SELECT 'rolegrant'||CHR(31)||''||CHR(31)||grantee||CHR(31)||'0'||CHR(31)||LISTAGG(granted_role||DECODE(admin_option,'YES',' WITH ADMIN',''), ', ' ON OVERFLOW TRUNCATE) WITHIN GROUP (ORDER BY granted_role) FROM dba_role_privs
 WHERE grantee IN (SELECT username FROM dba_users WHERE oracle_maintained = 'N') GROUP BY grantee;
SELECT 'tabgrant'||CHR(31)||owner||CHR(31)||table_name||' -> '||grantee||CHR(31)||'0'||CHR(31)||LISTAGG(privilege||DECODE(grantable,'YES',' WITH GRANT',''), ', ' ON OVERFLOW TRUNCATE) WITHIN GROUP (ORDER BY privilege) FROM dba_tab_privs
 WHERE owner IN (SELECT username FROM dba_users WHERE oracle_maintained = 'N') GROUP BY owner, table_name, grantee;
EXIT
`

func parseOracle(out []byte, db string) []dbObj {
	type acc struct {
		kind, schema, name string
		lines              map[int]string
	}
	groups := map[string]*acc{}
	var order []string
	var objs []dbObj
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.SplitN(strings.TrimRight(l, "\r "), "\x1f", 5)
		if len(f) != 5 {
			continue
		}
		n, _ := strconv.Atoi(strings.TrimSpace(f[3]))
		switch f[0] {
		case "src", "col":
			kind, name := "table", f[2]
			if f[0] == "src" {
				typ, nm, _ := strings.Cut(f[2], " ")
				kind, name = strings.ToLower(strings.ReplaceAll(typ, " ", "_")), nm
			}
			k := kind + "/" + f[1] + "." + name
			g := groups[k]
			if g == nil {
				g = &acc{kind: kind, schema: f[1], name: name, lines: map[int]string{}}
				groups[k] = g
				order = append(order, k)
			}
			g.lines[n] = f[4]
		case "view":
			objs = append(objs, dbObj{Kind: "view", DB: db, Schema: f[1], Name: f[2], Def: f[4]})
		case "user":
			objs = append(objs, dbObj{Kind: "role", DB: db, Name: f[2], Def: f[4]})
		case "sysgrant", "rolegrant", "tabgrant":
			objs = append(objs, dbObj{Kind: "grant", DB: db, Schema: f[1], Name: strings.TrimSuffix(f[0], "grant") + ":" + f[2], Def: f[4]})
		}
	}
	for _, k := range order {
		g := groups[k]
		var nums []int
		for n := range g.lines {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		var b strings.Builder
		for i, n := range nums {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(g.lines[n])
		}
		joiner := b.String()
		if g.kind == "table" {
			joiner = strings.ReplaceAll(joiner, "\n", ",\n")
		}
		objs = append(objs, dbObj{Kind: g.kind, DB: db, Schema: g.schema, Name: g.name, Def: joiner})
	}
	return objs
}

func (a *Agent) snapOracle(ctx context.Context, t DBTarget) ([]dbObj, []string, error) {
	bin, err := findClient([]string{"sqlplus"}, []string{"/opt/oracle/instantclient*/sqlplus", "/usr/lib/oracle/*/client64/bin/sqlplus", "/opt/oracle/product/*/*/bin/sqlplus", `C:\oracle\instantclient*\sqlplus.exe`, `C:\app\*\product\*\*\bin\sqlplus.exe`})
	if err != nil {
		return nil, nil, err
	}
	pw, err := a.dbPassword(t)
	if err != nil {
		return nil, nil, err
	}
	var connect string
	if t.User == "" {
		connect = "CONNECT / AS SYSDBA" // OS authentication (os_user oracle)
	} else {
		if strings.ContainsAny(pw, "\"\n") {
			return nil, nil, errors.New("mot de passe Oracle : guillemets interdits")
		}
		connect = fmt.Sprintf(`CONNECT %s/"%s"@//%s:%d/%s`, t.User, pw, nz(t.Host, "localhost"), nzInt(t.Port, 1521), nz(t.Service, "FREEPDB1"))
	}
	db := nz(t.Service, "oracle")
	out, err := runClient(ctx, t, bin, []string{"-S", "-L", "/nolog"}, nil, "WHENEVER SQLERROR EXIT SQL.SQLCODE\n"+connect+"\n"+oraScript)
	if err != nil {
		return nil, nil, err
	}
	var warn []string
	if !bytes.Contains(out, []byte("user\x1f")) {
		warn = append(warn, "comptes et privilèges non suivis (vues DBA_* inaccessibles : SELECT_CATALOG_ROLE requis)")
	}
	return parseOracle(out, db), warn, nil
}

func nzInt(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// ---------------------------------------------------------------- snapshots & drift

type dbSnapshot struct {
	At      time.Time         `json:"at"`
	Objects map[string]dbObj  `json:"objects"`
	Sums    map[string]string `json:"sums"`
}

func (a *Agent) dbSnapPath(name string) string {
	return filepath.Join(a.cfg.DataDir, "db", name+".json.gz")
}

func (a *Agent) loadDBSnap(name string) *dbSnapshot {
	f, err := os.Open(a.dbSnapPath(name))
	if err != nil {
		return nil
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	var s dbSnapshot
	if json.NewDecoder(zr).Decode(&s) != nil {
		return nil
	}
	return &s
}

func (a *Agent) saveDBSnap(name string, s *dbSnapshot) error {
	os.MkdirAll(filepath.Join(a.cfg.DataDir, "db"), 0o700)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	json.NewEncoder(zw).Encode(s)
	zw.Close()
	return writeFileAtomic(a.dbSnapPath(name), buf.Bytes(), 0o600)
}

var dbKindLabel = map[string]string{"table": "table", "view": "vue", "matview": "vue matérialisée", "foreign_table": "table externe", "function": "fonction", "procedure": "procédure",
	"trigger": "déclencheur", "role": "rôle", "grant": "privilèges", "schema": "schéma", "extension": "extension", "event_trigger": "déclencheur d'événement",
	"event": "événement planifié", "credential": "mot de passe", "login": "connexion", "principal": "utilisateur", "database": "base", "package": "paquetage",
	"package_body": "corps de paquetage", "type": "type", "type_body": "corps de type"}

func dbPath(t DBTarget, o dbObj) string {
	p := "db://" + t.Engine + "/" + t.Name
	if o.DB != "" {
		p += "/" + o.DB
	}
	name := o.Name
	if o.Schema != "" {
		name = o.Schema + "." + o.Name
		if o.Name == "" {
			name = o.Schema
		}
	}
	return p + "/" + o.Kind + "/" + name
}

// diffDB compares two snapshots and builds the events.
func diffDB(t DBTarget, prev, cur map[string]dbObj) []Event {
	now := time.Now().Unix()
	var evs []Event
	mk := func(o dbObj, action string, old *dbObj) Event {
		e := Event{Time: now, Path: dbPath(t, o), Action: action, Source: "db", Category: "Base de données", User: o.Owner,
			Operation: dbKindLabel[o.Kind] + " " + map[string]string{"created": "créé(e)", "modified": "modifié(e)", "deleted": "supprimé(e)"}[action]}
		if action != "deleted" {
			e.SHA256, e.Size = o.sum(), int64(len(o.Def))
			if !secretKinds[o.Kind] {
				e.Content = capText(o.Def)
			}
		}
		if old != nil {
			e.PrevSHA = old.sum()
			if !secretKinds[old.Kind] {
				e.PrevContent = capText(old.Def)
			}
			var ch []string
			if old.Def != o.Def {
				ch = append(ch, "definition")
			}
			if old.Owner != o.Owner {
				ch = append(ch, "owner")
			}
			e.Changes = ch
		}
		return e
	}
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		o := cur[k]
		p, ok := prev[k]
		switch {
		case !ok:
			evs = append(evs, mk(o, "created", nil))
		case p.sum() != o.sum():
			evs = append(evs, mk(o, "modified", &p))
		}
	}
	for k, p := range prev {
		if _, ok := cur[k]; !ok {
			e := mk(p, "deleted", nil)
			e.PrevSHA = p.sum()
			if !secretKinds[p.Kind] {
				e.PrevContent = capText(p.Def)
			}
			evs = append(evs, e)
		}
	}
	return evs
}

func capText(s string) string {
	if len(s) > 256<<10 {
		return s[:256<<10] + "\n… (tronqué)"
	}
	return s
}

var dbMu sync.Mutex

// snapshotDB reads one target and reports the changes since the previous
// reading. The first reading is the reference: no event.
func (a *Agent) snapshotDB(ctx context.Context, t DBTarget) (string, error) {
	if err := a.validateDB(t); err != nil {
		return "", fmt.Errorf("base %s : %v", t.Name, err)
	}
	t0 := time.Now()
	var objs []dbObj
	var warn []string
	var err error
	switch t.Engine {
	case "postgres":
		objs, warn, err = a.snapPostgres(ctx, t)
	case "mysql":
		objs, warn, err = a.snapMySQL(ctx, t)
	case "mssql":
		objs, warn, err = a.snapMSSQL(ctx, t)
	case "oracle":
		objs, warn, err = a.snapOracle(ctx, t)
	}
	if err != nil {
		return "", fmt.Errorf("base %s : %v", t.Name, err)
	}
	cur := make(map[string]dbObj, len(objs))
	for _, o := range objs {
		cur[o.key()] = o
	}
	dbMu.Lock()
	defer dbMu.Unlock()
	prev := a.loadDBSnap(t.Name)
	n := 0
	if prev != nil {
		evs := diffDB(t, prev.Objects, cur)
		// a database that disappears entirely is reported once, not object by object
		if len(cur) == 0 && len(prev.Objects) > 0 {
			return "", fmt.Errorf("base %s : catalogue vide (droits retirés ?) ; référence conservée", t.Name)
		}
		for _, e := range evs {
			a.emit(e)
		}
		n = len(evs)
	}
	if err := a.saveDBSnap(t.Name, &dbSnapshot{At: time.Now().UTC(), Objects: cur}); err != nil {
		return "", err
	}
	counts := map[string]int{}
	for _, o := range cur {
		counts[o.Kind]++
	}
	var parts []string
	for k, v := range counts {
		parts = append(parts, fmt.Sprintf("%d %s", v, nz(dbKindLabel[k], k)))
	}
	sort.Strings(parts)
	msg := fmt.Sprintf("base %s (%s) : %d objet(s) lus en %d ms [%s], %d changement(s)", t.Name, t.Engine, len(cur), time.Since(t0).Milliseconds(), strings.Join(parts, ", "), n)
	if prev == nil {
		msg += " — référence établie"
	}
	for _, w := range warn {
		msg += " ; " + w
	}
	return msg, nil
}

// maybeSnapshotDBs reads the databases of the policy when due; failed is
// true when a database could not be read.
func (a *Agent) maybeSnapshotDBs(ctx context.Context, force bool) (summary string, failed bool) {
	p := a.Policy()
	if len(p.Databases) == 0 || a.passive {
		return "aucune base de données dans la politique", false
	}
	var out []string
	for _, t := range p.Databases {
		every := time.Duration(clampI(nzI(t.IntervalMinutes, 15), 1, 1440)) * time.Minute
		a.mu.Lock()
		last := a.dbLast[t.Name]
		a.mu.Unlock()
		if !force && time.Since(last) < every {
			continue
		}
		a.mu.Lock()
		a.dbLast[t.Name] = time.Now()
		a.mu.Unlock()
		msg, err := a.snapshotDB(ctx, t)
		if err != nil {
			log.Printf("intégrité des bases : %v", err)
			a.dbErr(t, err)
			out = append(out, err.Error())
			failed = true
			continue
		}
		log.Print(msg)
		out = append(out, msg)
	}
	return strings.Join(out, " | "), failed
}

// dbErr reports a reading failure once per hour as an agent event.
func (a *Agent) dbErr(t DBTarget, err error) {
	a.mu.Lock()
	last := a.dbErrAt[t.Name]
	if time.Since(last) < time.Hour {
		a.mu.Unlock()
		return
	}
	a.dbErrAt[t.Name] = time.Now()
	a.mu.Unlock()
	a.emit(Event{Path: "db://" + t.Engine + "/" + t.Name, Action: "attributes", Source: "agent", Category: "Intégrité de l'agent",
		Operation: "lecture du catalogue impossible : " + err.Error()})
}
