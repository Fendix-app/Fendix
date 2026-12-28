package secrets

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPythonCredentialContext(t *testing.T) {
	const scheme = "postgres://user:"
	const prefix = "url = f\"" + scheme
	const end = "@db.invalid/app\""
	const db = "SEC-DB_CONNECTION_STRING"
	const password = "SEC-HARDCODED_PASSWORD"
	const sample = "fixture" + "-credential"
	for _, tc := range []struct {
		name, file, line, id string
		count                int
	}{
		{"field", "settings.py", prefix + "{password}" + end, db, 0},
		{"comment", "settings.py", "# " + prefix + "{password}" + end, db, 1},
		{"lookup", "settings.py", prefix + "{env['DATABASE_PASSWORD']}" + end, db, 0},
		{"ordinary string", "settings.py", "url = \"" + scheme + "{password}" + end, db, 1},
		{"escaped braces", "settings.py", prefix + "{{password}}" + end, db, 1},
		{"literal suffix", "settings.py", prefix + "{password}-extra" + end, db, 1},
		{"quoted constant", "settings.py", prefix + "{'literal'}" + end, db, 1},
		{"non python", "settings.txt", prefix + "{password}" + end, db, 1},
		{"neighbor", "settings.py", prefix + "{password}" + end + "; other = \"" + scheme + sample + end, db, 1},
		{"schema gloss", "api.py", "# (AccountPassword: \"Normalize Unicode before validating the length\"), documented here", password, 0},
		{"unrelated phrase", "api.py", "# (AccountPassword: \"alpha bravo charlie delta\")", password, 1},
		{"assignment", "api.py", "AccountPassword = \"" + sample + "\"", password, 1},
		{"credential comment", "api.py", "# password: \"" + sample + "\"", password, 1},
		{"compound assignment", "api.py", "class Login:\n    AccountPassword: \"" + sample + "\"", password, 1},
		{"same line", "api.py", "# (AccountPassword: \"Normalize Unicode before validating the length\") password=\"" + sample + "\"", password, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			writeFile(t, d, tc.file, tc.line+"\n")
			got, err := Scan(context.Background(), d)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, f := range got {
				if f.ID == tc.id {
					count++
				}
				if strings.Contains(f.Evidence, sample) {
					t.Error("credential appears unredacted")
				}
			}
			if count != tc.count {
				t.Fatalf("got %d matches, want %d", count, tc.count)
			}
		})
	}
}

// A URL whose password slot is a replacement field is dropped only when the
// file shows no literal credential for it: none elsewhere in the URL, and none
// assigned to the name the field reads.
func TestPythonDatabaseURLFieldKeepsLiteralCredentials(t *testing.T) {
	const sample = "fixture" + "-credential"
	const url = "url = f\"postgres://user:{password}@db.invalid/app"
	const lookup = "url = f\"postgres://user:{env['DATABASE_PASSWORD']}@db.invalid/app\"\n"
	const lit = "\"" + sample + "\""
	// One statement longer than the scanner keeps, and one line longer than a window.
	longStatement := "password = pick([\n" + strings.Repeat("    \"x\",\n", pythonStatementBytes/8+1) + "    " + lit + ",\n])\n"
	longLine := "data = \"" + strings.Repeat("x", lineWindowBytes+100) + "\"; password = os.getenv(\"DB_PASSWORD\", " + lit + ")\n"
	docstring := "\"\"\"\n" + strings.Repeat("A line of the module's documentation.\n", 2000) + "\"\"\"\n"
	for _, tc := range []struct {
		name, body string
		count      int
	}{
		{"query secret", url + "?sslpassword=" + sample + "\"\n", 1},
		{"later query secret", url + "?sslmode=require&sslpassword=" + sample + "\"\n", 1},
		{"query token", url + "?authMechanismProperties=AWS_SESSION_TOKEN:" + sample + "\"\n", 1},
		{"query secret with a field in it", url + "?sslpassword={ssl}-" + sample + "\"\n", 1},
		{"query secret past the scan", url + "?sslcert={env['CERT']}&options=" + strings.Repeat("x", connectionURLScan) + "&sslpassword=" + sample + "\"\n", 1},
		{"query field", url + "?sslpassword={ssl}\"\n", 0},
		{"query lookup", url + "?sslpassword={env['SSL_PASSWORD']}\"\n", 0},
		{"query options", url + "?sslmode=require&sslkey=/certs/client.pem\"\n", 0},

		{"assigned before", "password = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"assigned after", "def build():\n    " + url + "\"\n\npassword = '" + sample + "'\n", 1},
		{"annotated", "password: str = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"parameter default", "def build(host, password=\"" + sample + "\"):\n    " + url + "\"\n", 1},
		{"parameter after an annotated one", "def build(host: str, password=\"" + sample + "\"):\n    " + url + "\"\n", 1},
		{"annotated parameters", "def build(host: str, password: str = \"" + sample + "\"):\n    " + url + "\"\n", 1},
		{"generic annotation", "password: Annotated[Optional[str], 'db'] = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"union annotation", "password: str | None = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"one-line branch", "if debug: password = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"chained", "password = fallback = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"unpacked", "password, user = \"" + sample + "\", \"app\"\n" + url + "\"\n", 1},
		{"chained with an attribute", "password = self.password = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"unpacked second", "user, password = load(), \"" + sample + "\"\n" + url + "\"\n", 1},
		{"mapping entry", "env = {'DATABASE_PASSWORD': '" + sample + "'}\n" + lookup, 1},
		{"mapping assignment", "env['DATABASE_PASSWORD'] = '" + sample + "'\n" + lookup, 1},

		// The name is given a value the file writes, by a way other than
		// NAME = "literal".
		{"fallback in a call", "password = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"fallback after or", "password = os.environ.get(\"DB_PASSWORD\") or " + lit + "\n" + url + "\"\n", 1},
		{"fallback in a conditional", "password = os.environ[\"DB_PASSWORD\"] if production else " + lit + "\n" + url + "\"\n", 1},
		{"fallback as a keyword", "password = config(\"DB_PASSWORD\", default=" + lit + ")\n" + url + "\"\n", 1},
		{"fallback by position", "password = config(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"fallback from a name", "DEFAULT = " + lit + "\npassword = os.getenv(\"DB_PASSWORD\", DEFAULT)\n" + url + "\"\n", 1},
		{"fallback set in the environment", "os.environ.setdefault(\"DB_PASSWORD\", " + lit + ")\npassword = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"alias", "secret = " + lit + "\npassword = secret\n" + url + "\"\n", 1},
		{"alias of an alias", "first = " + lit + "\nsecond = first\npassword = second\n" + url + "\"\n", 1},
		{"literal on the next line", "password = (\n    " + lit + "\n)\n" + url + "\"\n", 1},
		{"literal after a backslash", "password = \\\n    " + lit + "\n" + url + "\"\n", 1},
		{"formatted literal", "password = f\"" + sample + "{suffix}\"\n" + url + "\"\n", 1},
		{"literal through a call", "password = b64decode(" + lit + ").decode()\n" + url + "\"\n", 1},
		{"unpacked from a call", "user, password = load(client, \"prod\")\n" + url + "\"\n", 1},
		{"read from another object", "password = settings.DB_PASSWORD\n" + url + "\"\n", 1},
		{"loop variable", "for password in (" + lit + ", \"other\"):\n    " + url + "\"\n", 1},
		{"added to", "password = os.environ[\"DB_PASSWORD\"]\npassword += " + lit + "\n" + url + "\"\n", 1},
		{"assigned in an expression", "if (password := load(" + lit + ")):\n    " + url + "\"\n", 1},
		{"parameter default from a call", "def build(password=os.getenv(\"DB_PASSWORD\", " + lit + ")):\n    " + url + "\"\n", 1},
		{"item given a fallback", "env['DATABASE_PASSWORD'] = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + lookup, 1},
		{"mapping from a call", "env = load(" + lit + ")\n" + lookup, 1},
		{"assigned by code in a string", "exec(\"password = '" + sample + "'\")\n" + url + "\"\n", 1},
		{"with a number", "password = 12345678\n" + url + "\"\n", 1},
		{"bytes decoded", "password = b" + lit + ".decode()\n" + url + "\"\n", 1},
		{"triple-quoted fallback", "password = os.getenv(\"DB_PASSWORD\", \"\"" + lit + "\"\")\n" + url + "\"\n", 1},
		{"after a semicolon", "user = os.environ[\"DB_USER\"]; password = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"reader defined in the file", "def config(name):\n    return " + lit + "\n\npassword = config(\"DB_PASSWORD\")\n" + url + "\"\n", 1},
		{"bound by with", "with vault() as password:\n    " + url + "\"\n", 1},
		{"bound by a pattern", "match settings:\n    case {\"password\": password}:\n        " + url + "\"\n", 1},
		{"comprehension variable", "urls = [" + url[len("url = "):] + "\" for password in passwords]\n", 1},
		{"assigned by an exec statement", "exec \"password = '" + sample + "'\"\n" + url + "\"\n", 1},
		{"written into the module's names", "globals()[\"password\"] = load()\n" + url + "\"\n", 1},
		{"written into the local names", "password = os.environ[\"DB_PASSWORD\"]\nlocals()[\"password\"] = load()\n" + url + "\"\n", 1},
		{"written into the names vars gives", "password = os.environ[\"DB_PASSWORD\"]\nvars()[\"password\"] = load()\n" + url + "\"\n", 1},
		{"set as an attribute", "password = os.environ[\"DB_PASSWORD\"]\nsetattr(module, \"password\", load())\n" + url + "\"\n", 1},
		{"written into a namespace", "password = os.environ[\"DB_PASSWORD\"]\nmodule.__dict__.update(password=load())\n" + url + "\"\n", 1},
		{"written into the module's entry in sys.modules", "password = os.environ[\"DB_PASSWORD\"]\nsys.modules[__name__].password = load()\n" + url + "\"\n", 1},
		{"assigned by code in a string, through builtins", "import builtins\n\nbuiltins.exec(\"password = '" + sample + "'\")\n" + url + "\"\n", 1},
		{"assigned by a builtin looked up by its name", "run = getattr(__builtins__, \"exec\")\nrun(\"password = '" + sample + "'\")\n" + url + "\"\n", 1},
		// The environment and a mapping are written to in other ways than an item.
		{"environment updated by keyword", "os.environ.update(DB_PASSWORD=load())\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment updated from a mapping", "os.environ.update({\"DB_PASSWORD\": load()})\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment updated from a name", "os.environ.update(defaults)\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment merged with a mapping", "os.environ |= {\"DB_PASSWORD\": load()}\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment merged with a name", "os.environ |= defaults\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment item under a name", "os.environ[name] = load()\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment default under a name", "os.environ.setdefault(name, load())\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment item set by its method", "os.environ.__setitem__(\"DB_PASSWORD\", load())\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"mapping updated by keyword", "def build(env):\n    env.update(DATABASE_PASSWORD=load())\n    " + lookup, 1},
		{"mapping updated from a call", "def build(env):\n    env.update(load())\n    " + lookup, 1},
		{"mapping item under a name", "def build(env):\n    env[name] = load()\n    " + lookup, 1},
		{"mapping default under a name", "def build(env):\n    env.setdefault(name, load())\n    " + lookup, 1},
		// A reader of the environment is one only while its name is.
		{"reader assigned in the file", "config = lambda name: " + lit + "\npassword = config(\"DB_PASSWORD\")\n" + url + "\"\n", 1},
		{"reader imported from the project", "from settings import env\n\npassword = env(\"DB_PASSWORD\")\n" + url + "\"\n", 1},
		{"reader given a default for the setting", "import environ\n\nenv = environ.Env(DB_PASSWORD=(str, " + lit + "))\npassword = env(\"DB_PASSWORD\")\n" + url + "\"\n", 1},
		{"environment module replaced", "os = load()\npassword = os.getenv(\"DB_PASSWORD\")\n" + url + "\"\n", 1},
		{"environment module replaced, read by item", "os = load()\npassword = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"environment module replaced, read through a name", "os = load()\nenv = os.environ\npassword = env[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"a name spelled like a soft keyword is assigned", "match: str = load()\npassword = match\n" + url + "\"\n", 1},
		{"environment replaced", "os.environ = load()\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 1},
		{"prompt replaced", "input = lambda prompt: " + lit + "\npassword = input(\"Password: \")\n" + url + "\"\n", 1},
		{"encoder replaced", "quote_plus = lambda value: " + lit + "\npassword = quote_plus(os.environ[\"DB_PASSWORD\"])\n" + url + "\"\n", 1},
		// A parameter takes what the file passes to the function.
		{"passed to the function that builds it", "def build(user, password):\n    " + url + "\"\n" + "\nbuild(\"app\", " + lit + ")\n", 1},
		{"passed before the function is defined", "def main():\n    build(\"app\", " + lit + ")\n\ndef build(user, password):\n    " + url + "\"\n", 1},
		{"passed through a name", "def build(user, password):\n    " + url + "\"\n" + "\nsecret = " + lit + "\nbuild(\"app\", secret)\n", 1},
		{"passed to a method", "class Store:\n    def connect(self, password):\n        " + url + "\"\n" + "\nStore().connect(" + lit + ")\n", 1},
		{"passed to the class", "class Store:\n    def __init__(self, user, password):\n        " + url + "\"\n" + "\nstore = Store(\"app\", " + lit + ")\n", 1},
		{"passed among unpacked arguments", "def build(user, password):\n    " + url + "\"\n" + "\nbuild(*values)\n", 1},
		{"passed by keyword from a call", "def build(user, password):\n    " + url + "\"\n" + "\nbuild(user=\"app\", password=load())\n", 1},
		{"passed in a nested call", "def build(user, password):\n    " + url + "\"\n" + "\nengines.append(build(\"app\", " + lit + "))\n", 1},
		{"passed among the rest of the arguments", "def build(*rest):\n    user, password = rest\n    " + url + "\"\n" + "\nbuild(os.environ[\"DB_USER\"], " + lit + ")\n", 1},
		{"passed by keyword to a function that collects them", "def build(**env):\n    " + lookup + "\nbuild(DATABASE_PASSWORD=" + lit + ")\n", 1},
		{"passed in a mapping that is unpacked", "def build(user, password):\n    " + url + "\"\n" + "\nbuild(**settings)\n", 1},
		{"passed in a mapping that is unpacked, to the class", "class Store:\n    def __init__(self, *, password):\n        " + url + "\"\n" + "\nstore = Store(**settings)\n", 1},
		{"passed more brackets deep than are read", "def build(user, password):\n    " + url + "\"\n" + "\nengines = [[[[[[[[build(\"app\", os.environ[\"DB_PASSWORD\"])]]]]]]]]\n", 1},
		{"default in a decorator's option", "import click\n\n@click.command()\n@click.option(\"--password\", default=" + lit + ")\ndef main(password):\n" + "    " + url + "\"\n", 1},
		{"values in a decorator's list", "import pytest\n\n@pytest.mark.parametrize(\"password\", [" + lit + "])\ndef check(password):\n" + "    " + url + "\"\n", 1},
		{"decorator of several lines", "@click.option(\n    \"--password\",\n    default=" + lit + ",\n)\ndef main(password):\n" + "    " + url + "\"\n", 1},
		{"decorator above another with no arguments", "@click.option(\"--password\", default=" + lit + ")\n@click.command()\ndef main(password):\n" + "    " + url + "\"\n", 1},
		{"decorator and a comment above the function", "@click.option(\"--password\", default=" + lit + ")\n# the entry point\ndef main(password):\n" + "    " + url + "\"\n", 1},
		{"decorator above an async function", "@option(\"--password\", default=" + lit + ")\nasync def main(password):\n" + "    " + url + "\"\n", 1},
		{"decorator given a name the file writes", "DEFAULT = " + lit + "\n\n@click.option(\"--password\", default=DEFAULT)\ndef main(password):\n" + "    " + url + "\"\n", 1},
		{"default of a field that a validator reads", "class Settings(BaseSettings):\n    DB_PASSWORD: str = " + lit + "\n\n    @validator(\"DATABASE_URL\", pre=True)\n    def assemble(cls, v, values):\n        return f\"postgres://user:{values['DB_PASSWORD']}@db.invalid/app\"\n", 1},
		{"decorator with no arguments", "@staticmethod\ndef main(password):\n" + "    " + url + "\"\n", 0},
		{"decorator called with no arguments", "@click.command()\n@app.command( )\ndef main(password):\n" + "    " + url + "\"\n", 0},
		{"decorator of the function before", "@click.option(\"--name\", default=" + lit + ")\ndef other(name):\n    pass\n\ndef main(password):\n" + "    " + url + "\"\n", 0},
		{"decorator of a class", "@register(" + lit + ")\nclass Store:\n    pass\n\ndef main(password):\n" + "    " + url + "\"\n", 0},
		{"passed to the class through cls", "class Store:\n    def __init__(self, user, password):\n        " + url + "\"\n\n    @classmethod\n    def make(cls):\n        return cls(\"app\", " + lit + ")\n", 1},
		{"passed to the class through __class__", "class Store:\n    def __init__(self, user, password):\n        " + url + "\"\n\n    def copy(self):\n        return self.__class__(\"app\", " + lit + ")\n", 1},
		{"passed to a method with its receiver", "class Store:\n    def connect(self, password):\n        " + url + "\"\n" + "\nStore.connect(store, " + lit + ")\n", 1},
		{"passed to a method with its receiver, the class named in lower case", "class store_type:\n    def connect(self, password):\n        " + url + "\"\n" + "\nstore_type.connect(store, " + lit + ")\n", 1},
		{"passed to a method with its receiver, through a class of another file", "class Store(Shared):\n    def connect(self, password):\n        " + url + "\"\n" + "\nShared.connect(store, " + lit + ")\n", 1},
		{"passed with self to a method of another object", "class Store:\n    def connect(self, password):\n        " + url + "\"\n\n    def open(self):\n        base.connect(self, " + lit + ")\n", 1},
		{"reader built over a mapping the file names", "from starlette.config import Config\n\nsettings = load()\nconfig = Config(environ=settings)\npassword = config(\"DB_PASSWORD\")\n" + url + "\"\n", 1},
		{"after a literal that closes where another opens", "label = \"\"\"text\n\"\"\"; password = load(); other = \"\"\"\nmore\"\"\"\n" + url + "\"\n", 1},
		{"bound to a tuple by with", "with vault() as (user, password):\n    " + url + "\"\n", 1},
		{"bound to a tuple by with, in brackets", "with (vault() as [user, password]):\n    " + url + "\"\n", 1},
		// A join is over at a blank line, and the statement with it.
		{"after a line join and a blank line", "x = 1 \\\n\npassword = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"after a line join that a blank line ends", "def build():\n    return \\\n\npassword = os.getenv(\"DB_PASSWORD\", load())\n" + url + "\"\n", 1},
		{"after a literal's line join and a blank line", "label = \"text \\\n\npassword = load() \\\n\"\n" + url + "\"\n", 1},
		{"after text that is no target", "x = 1 password = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"joined after the bracket that closes it", "url = (\n    " + url[len("url = "):] + "\"\n) + \"?sslpassword=" + sample + "\"\n", 1},
		{"joined after the brackets that close it", "url = ((\n    " + url[len("url = "):] + "\"\n)) + options\n", 1},
		// Text that is not read as Python hides what follows it.
		{"after a quote that is not closed", "label = 'it's'; password = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"after a bracket that is not closed", "values = (1\npassword = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n", 1},
		{"between brackets that do not pair", "values = 1)\nmore = (\npassword = os.getenv(\"DB_PASSWORD\", " + lit + ")\n" + url + "\"\n)\n", 1},
		{"star import after a byte order mark", "\ufefffrom local_settings import *\n" + url + "\"\n", 1},
		{"in a statement too long to read", longStatement + url + "\"\n", 1},
		{"on a line too long to read", longLine + url + "\"\n", 1},

		// The name comes from another module.
		{"imported name", "from local_settings import password\n" + url + "\"\n", 1},
		{"imported under another name", "from local_settings import DB_PASS as password\n" + url + "\"\n", 1},
		{"imported in parentheses", "from local_settings import (\n    user,\n    password,\n)\n" + url + "\"\n", 1},
		{"star import", "from local_settings import *\n" + url + "\"\n", 1},
		{"alias of an imported name", "from local_settings import DB_PASS\npassword = DB_PASS\n" + url + "\"\n", 1},
		{"alias of a star import", "from local_settings import *\npassword = DB_PASS\n" + url + "\"\n", 1},
		{"imported mapping", "from local_settings import env\n" + lookup, 1},

		// The credential is in the URL's query, in a literal that continues the URL.
		{"query in the next literal", "url = (\n    " + url[len("url = "):] + "\"\n    \"?sslpassword=" + sample + "\"\n)\n", 1},
		{"query after a backslash", url + "\" \\\n    \"?sslpassword=" + sample + "\"\n", 1},
		{"query named pass", url + "?sslcert=client.pem&pass=" + sample + "\"\n", 1},
		{"query named db_pass", url + "?db_pass=" + sample + "\"\n", 1},
		{"query named auth", url + "?auth=" + sample + "\"\n", 1},

		// A field in the URL's query is a credential the file may write too.
		{"query field given a literal", "ssl = " + lit + "\n" + url + "?sslpassword={ssl}\"\n", 1},
		{"query field with a fallback", "ssl = os.getenv(\"SSL_PASSWORD\", " + lit + ")\n" + url + "?sslpassword={ssl}\"\n", 1},
		{"query field imported", "from local_settings import ssl\n" + url + "?sslpassword={ssl}\"\n", 1},
		{"query field that is not a name", url + "?sslpassword={settings.SSL_PASSWORD}\"\n", 1},

		{"environment", "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"environment by a call", "password = os.getenv(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"environment with no fallback", "password = os.environ.get(\"DB_PASSWORD\", None)\n" + url + "\"\n", 0},
		{"environment or nothing", "password = os.environ.get(\"DB_PASSWORD\") or \"\"\n" + url + "\"\n", 0},
		{"environment, quoted for a URL", "password = quote_plus(os.environ[\"DB_PASSWORD\"])\n" + url + "\"\n", 0},
		{"environment, stripped", "password = os.environ[\"DB_PASSWORD\"].strip()\n" + url + "\"\n", 0},
		{"environment on the next line", "password = os.environ.get(\n    \"DB_PASSWORD\",\n)\n" + url + "\"\n", 0},
		{"one of two variables", "password = os.environ[\"PRIMARY\"] if primary else os.environ[\"REPLICA\"]\n" + url + "\"\n", 0},
		{"alias of the environment", "secret = os.environ[\"DB_PASSWORD\"]\npassword = secret\n" + url + "\"\n", 0},
		{"setting reader", "password = config(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"imported setting reader", "from decouple import config\n\npassword = config(\"DB_PASSWORD\", default=None)\n" + url + "\"\n", 0},
		{"environment imported by name", "from os import environ\n\npassword = environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"environment, encoded", "from urllib.parse import quote\n\npassword = quote(os.environ[\"DB_PASSWORD\"], safe=\"\")\n" + url + "\"\n", 0},
		{"assignment in a comment", "password = os.environ[\"DB_PASSWORD\"]  # was load(" + lit + ")\n" + url + "\"\n", 0},
		{"assignment in a string", "usage = \"password = load('secret')\"\n" + url + "\"\n", 0},
		{"class attribute from the environment", "class Settings:\n    password: str = os.environ[\"DB_PASSWORD\"]\n    " + url + "\"\n", 0},
		{"prompt", "password = getpass.getpass(\"Password: \")\n" + url + "\"\n", 0},
		{"parameter", "def build(user, password, host):\n    " + url + "\"\n", 0},
		{"parameter on its own line", "def build(\n    user,\n    password,\n    host,\n):\n    " + url + "\"\n", 0},
		{"parameter that defaults to nothing", "def build(user: str, password: str | None = None):\n    " + url + "\"\n", 0},
		{"used and not assigned", "connect(user, password=password)\nif not password:\n    raise ValueError(\"no password\")\n" + url + "\"\n", 0},
		{"lookup in the environment", "env = os.environ\n" + lookup, 0},
		{"another mapping updated", "def build(env, headers):\n    headers.update(token=load())\n    " + lookup, 0},
		{"a digest updated", "digest.update(data)\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"environment updated from the environment", "os.environ.update(DB_HOST=os.environ[\"HOST\"])\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"environment merged with what it holds", "os.environ |= {\"DB_HOST\": os.environ[\"HOST\"]}\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"environment updated with what it holds, in a mapping", "os.environ.update({\"DB_HOST\": os.environ[\"HOST\"]})\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"reader of the decouple package", "from decouple import config\n\npassword = config(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"a type alias", "type Password = str\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"a literal that starts the statement after the brackets", "url = (\n    " + url[len("url = "):] + "\"\n)\n\"a statement of its own\"\n", 0},
		{"reader built from an environment file", "from starlette.config import Config\n\nconfig = Config(\".env\")\npassword = config(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"reader of the environs package", "from environs import Env\n\nenv = Env()\nenv.read_env()\npassword = env.str(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"reader with a type for a setting", "import environ\n\nenv = environ.Env(DEBUG=(bool, False))\npassword = env(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"passed from the environment", "def build(user, password):\n    " + url + "\"\n" + "\nbuild(\"app\", os.environ[\"DB_PASSWORD\"])\n", 0},
		{"another argument is written in the file", "def build(password, port):\n    " + url + "\"\n" + "\nbuild(os.environ[\"DB_PASSWORD\"], 5432)\n", 0},
		{"passed to a method from the environment", "class Store:\n    def connect(self, password, port):\n        " + url + "\"\n" + "\nStore().connect(os.environ[\"DB_PASSWORD\"], 5432)\n", 0},
		{"the rest of the arguments come from the environment", "def build(*rest):\n    user, password = rest\n    " + url + "\"\n" + "\nbuild(os.environ[\"DB_USER\"], os.environ[\"DB_PASSWORD\"])\n", 0},
		{"collected keywords come from the environment", "def build(**env):\n    " + lookup + "\nbuild(DATABASE_PASSWORD=os.environ[\"DB_PASSWORD\"])\n", 0},
		{"a keyword of another name is written in the file", "def build(**env):\n    " + lookup + "\nbuild(DATABASE_PASSWORD=os.environ[\"DB_PASSWORD\"], port=5432)\n", 0},
		{"passed from the environment, as deep as is read", "def build(user, password):\n    " + url + "\"\n" + "\nengines = [[[[[[[build(\"app\", os.environ[\"DB_PASSWORD\"])]]]]]]]\n", 0},
		{"a pattern and a statement on one line", "match event:\n    case Login(user=name): label = name\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"a name spelled like a soft keyword", "match = pattern.search(text)\ncase: int = 1\nmatch.group(1)\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"passed to a method of an object from the environment", "class Store:\n    def connect(self, password, port):\n        " + url + "\"\n" + "\nstore.connect(os.environ[\"DB_PASSWORD\"], 5432)\n", 0},
		{"reader built over the environment", "from starlette.config import Config\n\nconfig = Config(environ=os.environ)\npassword = config(\"DB_PASSWORD\")\n" + url + "\"\n", 0},
		{"an assignment in the text of a literal", "label = \"\"\"\npassword = load()\n\"\"\"\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"passed to another function", "def build(user, password):\n    " + url + "\"\n" + "\nreport(\"app\", " + lit + ")\n", 0},
		{"targets that are not names", "self.password = load()\ncache[key] = self.value\nfirst, *rest = parts\n(a, b), c = pairs\nhandler = lambda event=None: None\n" + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"closed by a bracket on the next line", "engine = create(\n    " + url[len("url = "):] + "\"\n)\n", 0},
		{"an argument of a call whose result is used", "engine = create(\n    " + url[len("url = "):] + "\"\n).connect()\n", 0},
		{"beside a method named exec", "password = os.environ[\"DB_PASSWORD\"]\nrow = session.exec(statement).first()\n" + url + "\"\n", 0},
		{"beside a method named setattr", "password = os.environ[\"DB_PASSWORD\"]\nmonkeypatch.setattr(client, \"timeout\", 5)\n" + url + "\"\n", 0},
		{"after a long docstring", docstring + "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"documented on the next line", url + "\"\n\"\"\"The database to connect to.\"\"\"\n", 0},
		{"another literal in the same call", "engine = create(\n    " + url[len("url = "):] + "\",\n    \"?sslpassword=" + sample + "\",\n)\n", 0},
		{"query named bypass", url + "?bypass=" + sample + "\"\n", 0},
		{"query named authSource", url + "?authSource=admin\"\n", 0},
		{"empty default", "password = \"\"\n" + url + "\"\n", 0},
		{"comparison", "if password == \"" + sample + "\":\n    pass\n" + url + "\"\n", 0},
		{"another field", "password = f\"{vault_value}\"\n" + url + "\"\n", 0},
		{"mapping entry for a variable", "errors = {'password': 'This field is required'}\n" + url + "\"\n", 0},
		{"variable for a mapping entry", "DATABASE_PASSWORD = 'name of the setting'\n" + lookup, 0},
		{"another name", "label_for_password = \"" + sample + "\"\n" + url + "\"\n", 0},
		{"wrapped arguments before a literal one", "engine = build(\n    user, password, driver=\"" + sample + "\"\n)\n" + url + "\"\n", 0},
		{"unpacked from lookups", "user, password = cfg[\"user\"], cfg[\"password\"]\n" + url + "\"\n", 0},
		{"tested on a one-line branch", "if password: driver = \"" + sample + "\"\n" + url + "\"\n", 0},
		{"argument before a literal one", "engine = build(password, driver=\"" + sample + "\")\n" + url + "\"\n", 0},
		{"attribute", "form.password = \"" + sample + "\"\n" + url + "\"\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			writeFile(t, d, "settings.py", tc.body)
			got, err := Scan(context.Background(), d)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, f := range got {
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					count++
				}
				if strings.Contains(f.Evidence, sample) {
					t.Errorf("credential appears unredacted: %s", f.Evidence)
				}
			}
			if count != tc.count {
				t.Fatalf("got %d matches, want %d", count, tc.count)
			}
		})
	}
}

// A statement is kept only up to pythonStatementBytes, however long it is: a
// file of one unclosed bracket costs that much memory and no more.
func TestPythonStatementIsBounded(t *testing.T) {
	var b pythonBindings
	b.read("values = [")
	for i := 0; i < 100_000 && !b.unsure; i++ {
		b.read(`    "0123456789abcdef",`)
	}
	if !b.unsure {
		t.Fatal("a statement of 2 MB was read to its end")
	}
	if len(b.masked) > pythonStatementBytes+64 || len(b.source) > pythonStatementBytes+64 {
		t.Errorf("kept %d bytes of the statement, want at most %d", len(b.masked), pythonStatementBytes)
	}
	// What follows is not read.
	b.read("password = 'later'")
	if len(b.masked) > pythonStatementBytes+64 || b.kept["password"] {
		t.Error("a file that is not followed was read on")
	}
}

// The reader takes every line of a file named .py, Python or not. A line it
// cannot place is read like any other, and the literal the file gives the
// field still keeps the finding.
func TestPythonReaderTakesAnyLine(t *testing.T) {
	const body = "password = \"fixture" + "-credential\"\nurl = f\"postgres://user:{password}@db.invalid/app\"\n"
	for _, line := range []string{
		"async : case x",
		"async : match x",
		"async :case",
		"async ) case x:",
		"async ,class",
		"async .def f(a",
		"async = with x as y",
		"async",
		"async async : case x",
		"from",
		"from x",
		"import",
		"async from",
	} {
		t.Run(line, func(t *testing.T) {
			// The reader takes it itself: nothing has to step in for it.
			var b pythonBindings
			b.read(line)
			b.finish()
			count := 0
			for _, f := range scanOne(t, "settings.py", line+"\n"+body) {
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("got %d matches, want 1", count)
			}
		})
	}
}

// The reader only removes findings. If it fails on a file, the file is not
// followed, which keeps them all, and the scan goes on. Each case puts the
// reader in a state no file leaves it in, where its next step fails.
func TestPythonReaderFailureKeepsFindings(t *testing.T) {
	t.Run("on a line", func(t *testing.T) {
		ls := &lineScanner{python: true}
		ls.bindings.depth = -1 // the next bracket shifts by it
		ls.notePythonLine(segment{lineno: 1, text: "value = (1)", first: true, last: true})
		if !ls.bindings.unsure {
			t.Fatal("the file is still followed")
		}
	})
	t.Run("after a URL", func(t *testing.T) {
		ls := &lineScanner{python: true}
		ls.notePythonDrop(&pythonDrop{closed: true, after: 99}, 1, "short")
		if !ls.bindings.unsure {
			t.Fatal("the file is still followed")
		}
	})
	t.Run("at the end of the file", func(t *testing.T) {
		ls := &lineScanner{python: true, out: []emitted{{python: &pythonDrop{}}}}
		b := &ls.bindings
		b.bound = map[string]bool{} // without the maps that are made with it
		b.params = map[string][][]string{"build": {{"password"}}}
		b.calls = map[string][]pythonArgument{pythonDirectCall + "build": {{kept: true}}}
		if got := ls.dropPythonFields(true); len(got) != 1 {
			t.Fatalf("kept %d findings, want 1", len(got))
		}
		if !ls.bindings.unsure {
			t.Fatal("the file is still followed")
		}
	})
}

// A chain of names is followed from end to end, however long, and once for the
// file: the value at its start decides.
func TestPythonChainOfNamesIsFollowed(t *testing.T) {
	const url = "url = f\"postgres://user:{password}@db.invalid/app\"\n"
	for _, tc := range []struct {
		name, first string
		count       int
	}{
		{"from the environment", "os.environ[\"DB_PASSWORD\"]", 0},
		{"from a literal", "\"fixture" + "-credential\"", 1},
		{"from a call", "load()", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body strings.Builder
			body.WriteString("import os\n\nname0 = " + tc.first + "\n")
			const names = 20_000
			for i := 1; i < names; i++ {
				fmt.Fprintf(&body, "name%d = name%d\n", i, i-1)
			}
			fmt.Fprintf(&body, "password = name%d\n", names-1)
			// Many URLs: what the names hold is worked out once for them all.
			body.WriteString(strings.Repeat(url, 200))
			count := 0
			for _, f := range scanOne(t, "settings.py", body.String()) {
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					count++
				}
			}
			if count != tc.count*200 {
				t.Fatalf("got %d matches, want %d", count, tc.count*200)
			}
		})
	}
}

// What is recorded about a file is bounded. A name that takes its value from
// more names than are followed counts as holding a value the file writes, and
// a file with more names than are recorded is not followed, and what was
// recorded about it is let go.
func TestPythonRecordsAreBounded(t *testing.T) {
	t.Run("the names one name takes a value from", func(t *testing.T) {
		var b pythonBindings
		var values []string
		for i := 0; i < pythonSources+1; i++ {
			values = append(values, fmt.Sprintf("v%d", i))
		}
		b.read("few = v0, v1")
		b.read("most = " + strings.Join(values[:pythonSources], ", "))
		b.read("many = " + strings.Join(values, ", "))
		for _, v := range values {
			b.read("gathered = " + v)
		}
		if b.unsure {
			t.Fatal("the file is not followed")
		}
		if b.kept["few"] || len(b.deps["few"]) != 2 || b.kept["most"] || len(b.deps["most"]) != pythonSources {
			t.Errorf("few: kept %v, from %d names; most: kept %v, from %d names", b.kept["few"], len(b.deps["few"]), b.kept["most"], len(b.deps["most"]))
		}
		for _, name := range []string{"many", "gathered"} {
			if !b.kept[name] || len(b.deps[name]) != 0 {
				t.Errorf("%s takes a value from %d names and is followed to %d of them", name, len(values), len(b.deps[name]))
			}
		}
	})
	t.Run("the targets of one statement", func(t *testing.T) {
		var b pythonBindings
		var targets, values []string
		for i := 0; i < 1000; i++ {
			targets = append(targets, fmt.Sprintf("t%d", i))
		}
		for i := 0; i < pythonSources; i++ {
			values = append(values, fmt.Sprintf("v%d", i))
		}
		b.read(strings.Join(targets, ", ") + " = " + strings.Join(values, ", "))
		if b.unsure || b.kept["t0"] || len(b.deps["t0"]) != 1 || len(b.deps[b.deps["t999"][0]]) != pythonSources {
			t.Fatalf("unsure %v; t0: kept %v, from %v", b.unsure, b.kept["t0"], b.deps["t0"])
		}
		// One record for each target and each source, not one for each pair.
		if limit := 4 * (len(targets) + len(values)) * (pythonRecordCost + len("t999")); b.records > limit {
			t.Errorf("recorded %d bytes for one statement, want at most %d", b.records, limit)
		}
	})
	t.Run("the same name many times", func(t *testing.T) {
		var b pythonBindings
		for i := 0; i < 10_000; i++ {
			b.read("password = secret")
			b.read("build(secret, password)")
		}
		build := b.calls[pythonDirectCall+"build"]
		if b.unsure || len(b.deps["password"]) != 1 || len(build) != 2 || len(build[0].deps) != 1 {
			t.Fatalf("unsure %v, password from %v, build called with %v", b.unsure, b.deps["password"], build)
		}
		if b.records > 1<<10 {
			t.Errorf("recorded %d bytes for two statements that repeat", b.records)
		}
	})
	t.Run("the names of a file", func(t *testing.T) {
		var b pythonBindings
		for i := 0; i < 200_000 && !b.unsure; i++ {
			b.read(fmt.Sprintf("name%d = load()", i))
		}
		if !b.unsure {
			t.Fatalf("followed a file that records %d bytes", b.records)
		}
		if b.bound != nil || b.kept != nil || b.deps != nil || b.calls != nil || b.masked != nil {
			t.Error("what was recorded is still held")
		}
	})
	t.Run("the positions of a call", func(t *testing.T) {
		var b pythonBindings
		b.read("build(" + strings.Repeat("value, ", 100) + "\"written\")")
		build := b.calls[pythonDirectCall+"build"]
		if len(build) != pythonArguments {
			t.Fatalf("recorded %d positions, want %d", len(build), pythonArguments)
		}
		if !build[pythonArguments-1].kept || build[0].kept {
			t.Errorf("positions: %+v", build)
		}
	})
}

// Brackets are followed pythonBrackets deep and no deeper.
func TestPythonBracketsAreBounded(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		unsure     bool
	}{
		{"a value", "value = " + strings.Repeat("(", pythonBrackets) + "1" + strings.Repeat(")", pythonBrackets), false},
		{"a value, one deeper", "value = " + strings.Repeat("(", pythonBrackets+1) + "1" + strings.Repeat(")", pythonBrackets+1), true},
		{"a target, one deeper", strings.Repeat("[", pythonBrackets+1) + "name" + strings.Repeat("]", pythonBrackets+1) + " = value", true},
		{"calls, one deeper", "value = " + strings.Repeat("str(", pythonBrackets+1) + "name" + strings.Repeat(")", pythonBrackets+1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b pythonBindings
			b.read(tc.line)
			if b.unsure != tc.unsure {
				t.Fatalf("unsure = %v, want %v", b.unsure, tc.unsure)
			}
		})
	}
}

// The names a file gives a literal are kept up to pythonLiteralNames; a file
// with more is not followed, so its URL stays a finding.
func TestPythonLiteralNamesAreBounded(t *testing.T) {
	const url = "password = os.environ[\"DB_PASSWORD\"]\nurl = f\"postgres://user:{password}@db.invalid/app\"\n"
	for _, tc := range []struct {
		name  string
		names int
		count int
	}{
		{"as many as are kept", pythonLiteralNames, 0},
		{"one more", pythonLiteralNames + 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body strings.Builder
			for i := 0; i < tc.names; i++ {
				fmt.Fprintf(&body, "label%d = \"text\"\n", i)
			}
			body.WriteString(url)
			count := 0
			for _, f := range scanOne(t, "settings.py", body.String()) {
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					count++
				}
			}
			if count != tc.count {
				t.Fatalf("got %d matches, want %d", count, tc.count)
			}
		})
	}
	t.Run("a name longer than is kept", func(t *testing.T) {
		body := strings.Repeat("a", pythonNameBytes+1) + " = \"text\"\n" + url
		count := 0
		for _, f := range scanOne(t, "settings.py", body) {
			if f.ID == "SEC-DB_CONNECTION_STRING" {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("got %d matches, want 1", count)
		}
	})
}

// A literal that follows the URL's literal on its line goes on with the URL, so
// the match stays a finding. What that literal holds is not part of the match
// and is not redacted with it, here as before.
func TestPythonDatabaseURLContinuedOnItsLine(t *testing.T) {
	const url = "url = f\"postgres://user:{password}@db.invalid/app\""
	for _, tc := range []struct {
		name, line string
		count      int
	}{
		{"another literal", url + " \"?sslpassword=hunter2hunter2\"", 1},
		{"another literal, no space", url + "\"?sslpassword=hunter2hunter2\"", 1},
		{"joined by an operator", url + " + \"?sslpassword=hunter2hunter2\"", 1},
		{"joined to a name", url + " + options", 1},
		{"formatted", url + " % values", 1},
		{"a method of it", url + ".format(password=\"hunter2hunter2\")", 1},
		{"in brackets, joined by an operator", "url = (" + url[len("url = "):] + ") + \"?sslpassword=hunter2hunter2\"", 1},
		{"in brackets, formatted", "url = (" + url[len("url = "):] + ") % values", 1},
		{"returned in brackets, joined by an operator", "return (" + url[len("url = "):] + ") + options", 1},
		{"in brackets", "url = (" + url[len("url = "):] + ")", 0},
		{"an argument of a call", "engine = create(" + url[len("url = "):] + ")", 0},
		{"an argument of a call whose result is used", "engine = create(" + url[len("url = "):] + ").connect()", 0},
		{"an element of a list that is joined", "urls = [" + url[len("url = "):] + "] + others", 0},
		{"a comment", url + "  # the primary", 0},
		{"an argument", "connect(" + url[len("url = "):] + ", \"hunter2hunter2\")", 0},
		{"a condition", url + " if primary else None", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			for _, f := range scanOne(t, "settings.py", tc.line+"\n") {
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					count++
				}
			}
			if count != tc.count {
				t.Fatalf("got %d matches, want %d", count, tc.count)
			}
		})
	}
}

// A credential in the query of a userinfo URL is part of the match, so it is
// redacted like the password, in any kind of file.
func TestConnectionStringQueryCredentialRedacted(t *testing.T) {
	const first, second = "first" + "-credential", "second" + "-credential"
	const line = "db.url=postgres://user:" + first + "@db.invalid/app?sslmode=require&sslpassword=" + second + "&connect_timeout=10"
	d := t.TempDir()
	writeFile(t, d, "app.properties", line+"\n")
	got, err := Scan(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	ev := got[0].Evidence
	if strings.Contains(ev, first) || strings.Contains(ev, second) {
		t.Errorf("credential appears unredacted: %s", ev)
	}
	if keep := "@db.invalid/app?sslmode=require&sslpassword=["; !strings.Contains(ev, keep) {
		t.Errorf("evidence lost %q: %s", keep, ev)
	}

	// A ; or & that starts no property is part of the credential, as in a JDBC
	// password.
	for _, tail := range []string{";rest-of-it", "&rest-of-it", ";rest-of-it&connect_timeout=10"} {
		d := t.TempDir()
		writeFile(t, d, "app.properties", "u=redis://a:"+first+"@h.invalid/?sslpassword="+second+tail+"\n")
		got, err := Scan(context.Background(), d)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %d findings, %v; want 1", len(got), err)
		}
		if ev := got[0].Evidence; strings.Contains(ev, "rest-of-it") {
			t.Errorf("part of the credential appears unredacted: %s", ev)
		}
	}

	// Only the values are redacted: the property after one stays readable.
	spans := queryCredentialSpans(line, strings.IndexByte(line, '@'), len(line))
	if len(spans) != 1 || line[spans[0][0]:spans[0][1]] != second {
		t.Errorf("spans = %v, want the sslpassword value only", spans)
	}

	// The names a credential goes by in a query, and names that only hold
	// those letters.
	for _, tc := range []struct {
		query string
		spans []string
	}{
		{"?pass=" + second, []string{second}},
		{"?sslmode=require&db_pass=" + second, []string{second}},
		{"?auth=" + second, []string{second}},
		{"?x-auth=" + second + "&sslpassword=" + first, []string{second, first}},
		{"?bypass=shown&authSource=admin&oauth=shown&compass=shown", nil},
	} {
		u := "redis://a:b@h.invalid/" + tc.query
		var spans []string
		for _, sp := range queryCredentialSpans(u, strings.IndexByte(u, '@'), len(u)) {
			spans = append(spans, u[sp[0]:sp[1]])
		}
		if strings.Join(spans, " ") != strings.Join(tc.spans, " ") {
			t.Errorf("%s: credentials = %q, want %q", tc.query, spans, tc.spans)
		}
	}

	// The rule's match stops at the first quote. In a URL that opens a string
	// literal, a quote of the other kind and an escaped quote are part of the
	// credential, and the literal's own closing quote ends it.
	for _, tc := range []struct{ file, text string }{
		{"app.properties", "url=\"redis://a:" + first + "@h.invalid/?sslpassword=it's-" + second + "\"\n"},
		{"app.properties", "url='redis://a:" + first + "@h.invalid/?sslpassword=say-\"" + second + "\"'\n"},
		{"settings.py", "URL = \"redis://a:" + first + "@h.invalid/?sslpassword=a\\\"" + second + "\"\n"},
	} {
		d := t.TempDir()
		writeFile(t, d, tc.file, tc.text)
		got, err := Scan(context.Background(), d)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: got %d findings, %v; want 1", tc.text, len(got), err)
		}
		if ev := got[0].Evidence; strings.Contains(ev, second) {
			t.Errorf("part of the credential appears unredacted: %s", ev)
		}
	}
	// What follows the literal is not part of the URL.
	const list = "u = [\"redis://a:" + first + "@h/?token=" + second + "\", \"other=shown\"]"
	d = t.TempDir()
	writeFile(t, d, "app.properties", list+"\n")
	if got, err = Scan(context.Background(), d); err != nil || len(got) != 1 {
		t.Fatalf("got %d findings, %v; want 1", len(got), err)
	}
	if ev := got[0].Evidence; !strings.Contains(ev, "other=shown") || strings.Contains(ev, second) {
		t.Errorf("evidence = %s, want the query credential redacted and the next literal shown", ev)
	}
}

// Where a URL ends decides how much of a credential in its query is redacted,
// and where it ends depends on what the URL is written in. Every embedding
// below writes the same credentials by its own escaping rule, so the test knows
// which bytes of the line are the credential. All of them are redacted and
// nothing else is, except in the cells listed: there the text does not say
// where the URL ends, and the list is what was decided for each.
func TestConnectionStringQueryCredentialWithQuote(t *testing.T) {
	const first, second = "first" + "-credential", "second" + "-credential"
	const url = "redis://a:" + first + "@h.invalid/?sslpassword="
	long := strings.Repeat("x", 2*connectionURLScan)

	same := func(s string) string { return s }
	backslash := func(quote string) func(string) string {
		return strings.NewReplacer(`\`, `\\`, quote, `\`+quote).Replace
	}
	doubled := func(quote string) func(string) string {
		return strings.NewReplacer(quote, quote+quote).Replace
	}
	json := backslash(`"`)
	embeddings := []struct {
		name  string
		write func(string) string // the credential, as this embedding spells it
		line  func(string) string // the line around the URL
	}{
		{"bare", same, func(u string) string { return "URL=" + u }},
		{"bare, then a word", same, func(u string) string { return "URL=" + u + " other=shown" }},
		{"opens a literal", json, func(u string) string { return `u = "` + u + `"` }},
		{"opens a single-quoted literal", backslash(`'`), func(u string) string { return `u = '` + u + `'` }},
		{"opens a literal, then another", json, func(u string) string { return `u = ["` + u + `", "other=shown"]` }},
		{"opens a triple-quoted literal", json, func(u string) string { return `u = """` + u + `"""` }},
		{"inside a literal", json, func(u string) string { return `u = "dsn=` + u + `"` }},
		{"inside a literal, then another", json, func(u string) string { return `u = ["dsn=` + u + `", "other=shown"]` }},
		{"escaped once", func(s string) string { return json(json(s)) }, func(u string) string {
			return `{"b":"{\"u\":\"` + u + `\",\"k\":\"shown\"}"}`
		}},
		{"escaped twice", func(s string) string { return json(json(json(s))) }, func(u string) string {
			return `{"a":"{\"b\":\"{\\\"u\\\":\\\"` + u + `\\\",\\\"k\\\":\\\"shown\\\"}\"}"}`
		}},
		{"doubled apostrophes", doubled(`'`), func(u string) string { return `url: '` + u + `'` }},
		{"doubled apostrophes, inside a literal", doubled(`'`), func(u string) string { return `dsn: 'x=` + u + `'` }},
		{"doubled quotes", doubled(`"`), func(u string) string { return `name,"` + u + `",shown` }},
		{"prose", same, func(u string) string { return "Don't use " + u + " here" }},
	}
	credentials := []struct{ name, value string }{
		{"plain", second},
		{"apostrophe", "it's-" + second},
		{"quote", `a"` + second},
		{"quoted", "'" + second + "'"},
		{"apostrophe, then a comma", "a'," + second},
		{"quote, then a comma", `a",` + second},
		{"backslash, then a quote", `a\"` + second},
		{"backslash, then an apostrophe", `a\'` + second},
		{"two apostrophes", "a''" + second},
		{"two quotes", `a""` + second},
		{"ends with a quote", second + `"`},
		{"ends with an apostrophe", second + "'"},
		{"longer than the scan", "it's-" + second + long},
	}

	type cell struct{ embedding, credential string }
	// More than the credential is redacted: what follows it, up to the next
	// whitespace. "*" is every credential of the embedding.
	//
	//   - A quote directly followed by the same quote is read as a doubled
	//     one (YAML, SQL, CSV), so the end of a triple-quoted literal, and a
	//     credential that ends with an escaped quote, take the closing quote
	//     with them.
	//   - A URL longer than the scan has no end that was found.
	over := map[cell]string{
		{"opens a literal", "ends with a quote"}:                          `"`,
		{"opens a single-quoted literal", "quoted"}:                       `'`,
		{"opens a single-quoted literal", "ends with an apostrophe"}:      `'`,
		{"opens a literal, then another", "ends with a quote"}:            `",`,
		{"opens a triple-quoted literal", "*"}:                            `""`,
		{"opens a triple-quoted literal", "ends with a quote"}:            `"""`,
		{"inside a literal", "ends with a quote"}:                         `"`,
		{"inside a literal, then another", "ends with a quote"}:           `",`,
		{"opens a literal", "longer than the scan"}:                       `"`,
		{"opens a single-quoted literal", "longer than the scan"}:         `'`,
		{"opens a literal, then another", "longer than the scan"}:         `",`,
		{"opens a triple-quoted literal", "longer than the scan"}:         `"""`,
		{"inside a literal", "longer than the scan"}:                      `"`,
		{"inside a literal, then another", "longer than the scan"}:        `",`,
		{"escaped once", "longer than the scan"}:                          `\",\"k\":\"shown\"}"}`,
		{"escaped twice", "longer than the scan"}:                         `\\\",\\\"k\\\":\\\"shown\\\"}\"}"}`,
		{"doubled apostrophes", "longer than the scan"}:                   `'`,
		{"doubled apostrophes, inside a literal", "longer than the scan"}: `'`,
		{"doubled quotes", "longer than the scan"}:                        `",shown`,
	}
	// Less than the credential is redacted, and the rest of it shows. Prose
	// with an apostrophe before the URL reads as an open literal, which a later
	// apostrophe closes when a delimiter follows it; a credential that holds
	// exactly that cannot be told from the end of a literal.
	short := map[cell]string{
		{"prose", "quoted"}:                   "'",
		{"prose", "apostrophe, then a comma"}: "'," + second,
		{"prose", "ends with an apostrophe"}:  "'",
	}

	for _, e := range embeddings {
		for _, c := range credentials {
			t.Run(e.name+"/"+c.name, func(t *testing.T) {
				written := e.write(c.value)
				line := e.line(url + written)
				want := written
				extra, isOver := over[cell{e.name, c.name}]
				if !isOver {
					extra, isOver = over[cell{e.name, "*"}]
				}
				shown, isShort := short[cell{e.name, c.name}]
				switch {
				case isOver:
					want += extra
				case isShort:
					want = strings.TrimSuffix(want, shown)
				}

				// Another rule may report the quoted value too; no evidence shows it.
				n := 0
				for _, f := range scanOne(t, "app.properties", line+"\n") {
					if f.ID == "SEC-DB_CONNECTION_STRING" {
						n++
					}
					if !isShort && strings.Contains(f.Evidence, second) {
						t.Errorf("part of the credential appears unredacted: %s", f.Evidence)
					}
				}
				if n != 1 {
					t.Fatalf("got %d connection string findings, want 1", n)
				}
				matches := make([][][]int, len(patterns))
				for i := range patterns {
					matches[i] = patterns[i].regex.FindAllStringSubmatchIndex(line, -1)
				}
				var spans []string
				for _, sp := range lineSecretSpans(newLineIndex(line), patterns, matches) {
					spans = append(spans, line[sp[0]:sp[1]])
				}
				if len(spans) != 2 || spans[0] != first || spans[1] != want {
					got := fmt.Sprintf("%.90q", spans)
					t.Errorf("redacted spans = %s, want the password and %.90q", got, want)
				}
			})
		}
	}
}

// A line of thousands of connection strings costs what it costs without their
// queries. The search for a credential in a URL's query read on to the end of
// the string literal the URL sits in, and to the end of the window when the
// window starts inside one, so a window cost its URLs times its bytes. The bound
// is loose on purpose, and the best of three runs is taken.
func TestLineOfConnectionStringsCostsNoMoreWithQueries(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	line := func(password, tail string) string {
		var b strings.Builder
		b.WriteString("[")
		for i := 0; b.Len() < 200_000; i++ {
			fmt.Fprintf(&b, `"postgres://app:%s%08d@h.invalid/db%s",`, password, i, tail)
		}
		b.WriteString("0]\n")
		return b.String()
	}
	best := func(content string) time.Duration {
		min := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			s := time.Now()
			scanOne(t, "data.json", content)
			if d := time.Since(s); d < min {
				min = d
			}
		}
		return min
	}
	// A reference is not reported, and its span is still worked out.
	for _, password := range []string{"pw", "rds!db-403f5acc-6752-4edd-a4a9-"} {
		plain, query := best(line(password, "_sslmode_require")), best(line(password, "?sslmode=require"))
		if query > 6*plain+200*time.Millisecond {
			t.Errorf("password %q: 200 KB of URLs took %v with a query and %v without", password, query, plain)
		}
	}
	// JSON inside a string: the quote before each URL is an escaped one, and so
	// is the one after it, which is where the URL ends.
	escaped := func(tail string) string {
		return `{"body":"` + strings.ReplaceAll(line("pw", tail), `"`, `\"`) + `"}` + "\n"
	}
	if plain, query := best(escaped("_sslmode_require")), best(escaped("?sslmode=require")); query > 6*plain+200*time.Millisecond {
		t.Errorf("escaped JSON: 200 KB of URLs took %v with a query and %v without", query, plain)
	}
	// A URL in the middle of a literal, with a credential in its query. A window
	// that starts inside a literal sees each of these as outside one.
	inside := func(tail string) string {
		return strings.ReplaceAll(line("pw", tail), `"postgres:`, `"dsn=postgres:`)
	}
	if plain, query := best(inside("_sslpassword_abcdefgh")), best(inside("?sslpassword=abcdefgh")); query > 6*plain+200*time.Millisecond {
		t.Errorf("inside a literal: 200 KB of URLs took %v with a query and %v without", query, plain)
	}
	// A quote that closes no literal follows each URL, and the line has no
	// whitespace: no URL has an end within the scan, and each is redacted from
	// there to the end of the window.
	open := func(tail string) string {
		return strings.ReplaceAll(strings.ReplaceAll(line("pw", tail), `"postgres:`, `"y=postgres:`), `",`, `"z`)
	}
	if plain, query := best(open("_sslpassword_abcdefgh")), best(open("?sslpassword=abcdefgh")); query > 6*plain+200*time.Millisecond {
		t.Errorf("no end within the scan: 200 KB of URLs took %v with a query and %v without", query, plain)
	}
}

// The rule's match ends at any whitespace, and the password is extended to the
// last @ before a space or a tab only, so the password can end after the match
// does. The query is then empty, not a slice that ends before it starts.
func TestConnectionStringPasswordPastTheMatch(t *testing.T) {
	const first = "first" + "-credential"
	for _, line := range []string{
		"u=redis://a:" + first + "@x\f@h.invalid/?sslpassword=later",
		"u = \"redis://a:" + first + "@x\v@h.invalid/?sslpassword=later\"",
	} {
		got := scanOne(t, "app.properties", line+"\n")
		if len(got) != 1 {
			t.Fatalf("%q: got %d findings, want 1", line, len(got))
		}
		if strings.Contains(got[0].Evidence, first) {
			t.Errorf("credential appears unredacted: %s", got[0].Evidence)
		}
	}
}
