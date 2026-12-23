/*
 * @file script_test.go
 * @brief Tests of json_encode(): what it gives is safe in a script of the page and nowhere else.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestJSONInScripts(t *testing.T) {
	yes := []string{at(2, xss)}
	const x = `$x = $_GET['x'];`
	run(t, []testCase{
		{"in a script", x + ` ?><script>var a = <?php echo json_encode($x); ?>;</script><?php `, nil},
		{"with a short echo", x + ` ?><script type="text/javascript">var a = <?= json_encode($x) ?>;</script><?php `, nil},
		{"lines later", x + " ?><script>\nvar a = 1;\nvar b = <?= json_encode($x) ?>;\n</script><?php ", nil},
		{"in an echo", x + ` echo "<script>f(" . json_encode($x) . ")</script>";`, nil},
		{"with print", x + ` print "<script>f(" . json_encode($x) . ")</script>";`, nil},
		{"in a function that wraps it", x + ` function js($v) { return json_encode($v); } echo '<script>f(' . js($x) . ', ' . js($x) . ')</script>';`, nil},
		{"kept in a variable", x + ` $m = json_encode($x); echo "<script>f($m)</script>";`, nil},
		{"printed by a function", x + ` function show($v) { echo '<script>f(' . $v . ')</script>'; } show(json_encode($x));`, nil},
		{"after another value on the line", x + ` ?><script>f(<?= (int) $x ?>, <?= json_encode($x) ?>);</script><?php `, nil},
		{"with harmless flags", x + ` echo '<script>f(' . json_encode($x, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE) . ')</script>';`, nil},
		{"with the tags escaped", x + ` echo '<script>f(' . json_encode($x, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG) . ')</script>';`, nil},

		{"alone", x + ` echo json_encode($x);`, yes},
		{"without json_encode", x + ` ?><script>var a = <?= $x ?>;</script><?php `, yes},
		{"out of the script", x + ` ?><script>f();</script><p><?= json_encode($x) ?></p><?php `, yes},
		{"out of the script in the same echo", x + ` echo '<script>f()</script>' . json_encode($x);`, yes},
		{"one in and one out", x + ` echo '<script>f(' . json_encode($x) . ')</script>' . json_encode($x);`, yes},
		{"between quotes", x + ` ?><script>var a = '<?= json_encode($x) ?>';</script><?php `, yes},
		{"between quotes in an echo", x + ` echo "<script>var a = '" . json_encode($x) . "'</script>";`, yes},
		{"in an attribute", x + ` ?><script>f();</script><a onclick='f(<?= json_encode($x) ?>)'>a</a><?php `, yes},
		{"in the tag of the script", x + ` ?><script data-a=<?= json_encode($x) ?>></script><?php `, yes},
		{"with slashes as they are", x + ` echo '<script>f(' . json_encode($x, JSON_UNESCAPED_SLASHES) . ')</script>';`, yes},
		{"with that flag as a number", x + ` echo '<script>f(' . json_encode($x, 64) . ')</script>';`, yes},
		{"with flags that are not known", x + ` echo '<script>f(' . json_encode($x, $flags) . ')</script>';`, yes},
		{"decoded again", x + ` echo '<script>f(' . json_decode(json_encode($x)) . ')</script>';`, yes},
		{"printed out of a script by a function", x + ` function show($v) { echo '<p>' . $v . '</p>'; } show(json_encode($x));`, yes},
		{"the script of another function", `function open() { echo '<script>'; } function f() { echo 'a' . json_encode($_GET['x']); }`, yes},
		{"in SQL", x + ` mysqli_query($c, "SELECT '" . json_encode($x) . "'");`, []string{at(2, sqli)}},
	})
}
