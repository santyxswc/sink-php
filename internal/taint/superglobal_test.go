/*
 * @file superglobal_test.go
 * @brief Tests of the request read through $GLOBALS or under a name that a property holds.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestRequestThroughGlobals(t *testing.T) {
	const class = "class R {\n  protected $names = [1 => '_POST', 2 => '_GET'];\n  protected $other = ['config', 'lang'];\n  static $one = '_COOKIE';\n"
	yes := []string{at(2, xss)}
	run(t, []testCase{
		{"by its name", `echo $GLOBALS['_GET']['a'];`, yes},
		{"checked", `if (!ctype_digit($GLOBALS['_GET']['a'])) { exit; } echo $GLOBALS['_GET']['a'];`, nil},
		{"checked under its other name", `if (!ctype_digit($_GET['a'])) { exit; } echo $GLOBALS['_GET']['a'];`, nil},
		{"escaped", `echo htmlspecialchars($GLOBALS['_GET']['a']);`, nil},
		{"overwritten", `$GLOBALS['_GET']['a'] = 'x'; echo $_GET['a'];`, nil},
		{"the session", `$GLOBALS['_SESSION']['a'] = $_GET['q']; echo $_SESSION['a'];`, yes},
		{"a variable", `$n = '_GET'; echo $GLOBALS[$n]['a'];`, yes},
		{"a list", `foreach (['_GET', '_POST'] as $n) { echo $GLOBALS[$n]['a']; }`, yes},
		{"the keys of a list", `foreach (['_GET' => 1] as $n => $x) { echo $GLOBALS[$n]['a']; }`, yes},
		{"the values and not the keys", `foreach (['_GET' => 'config'] as $n => $x) { echo $GLOBALS[$x]['a']; }`, nil},
		{"a parameter", `function g($w) { return $GLOBALS[$w]['a']; } echo g('_COOKIE'); echo g('config');`, yes},
		{"not known", `echo $GLOBALS[$n]['a'];`, nil},
		{"another variable", `echo $GLOBALS['config']['a'];`, nil},
		{"unset", `foreach (['_GET'] as $n) { unset($GLOBALS[$n]); }`, nil},
		{"a property", class + "  function f() { foreach ($this->names as $c => $n) { echo $GLOBALS[$n]['a']; } }\n}", []string{at(6, xss)}},
		{"an element of a property", class + "  function f() { echo $GLOBALS[$this->names[2]]['a']; }\n}", []string{at(6, xss)}},
		{"a static property", class + "  function f() { echo $GLOBALS[self::$one]['a']; }\n}", []string{at(6, xss)}},
		{"a property that names others", class + "  function f() { foreach ($this->other as $n) { echo $GLOBALS[$n]['a']; } }\n}", nil},
		{"a variable named by a property", class + "  function f() { foreach ($this->names as $n) { echo $$n['a']; } }\n}", []string{at(6, xss)}},
		{"kept in the object", class + "  private $in;\n  function __construct() { foreach ($this->names as $c => $n) { $this->in[$c] = isset($GLOBALS[$n]) ? (array) $GLOBALS[$n] : []; } }\n  function get($k) { return $this->in[2][$k]; }\n}\n$r = new R(); echo $r->get('q');", []string{at(10, xss)}},
	})
}
