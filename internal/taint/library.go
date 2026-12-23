/*
 * @file library.go
 * @brief The class of what code that is not in the program returns, when the call says it: a case of an enum, and an
 * object that a container of services is asked for by its class.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// libraryResults are functions of PHP and of libraries that return an object,
// with its class. The program does not declare them.
var libraryResults = map[string]string{
	"adonewconnection": "adoconnection", "newadoconnection": "adoconnection",
	"mysqli_connect": "mysqli", "mysqli_init": "mysqli",
}

// containerCalls are the functions and methods that a container of services
// is asked with: app(Mailer::class), $container->get(Mailer::class).
var containerCalls = map[string]bool{"app": true, "resolve": true, "make": true, "makewith": true, "get": true}

// servedClass returns the class of the program that a container is asked for,
// or "". The program does not declare the function that is called.
func (p *program) servedClass(in *ir.Instr) string {
	if in.Call.Kind == ir.CallNew || in.Call.Kind == ir.CallDynamic || !containerCalls[normName(in.Call.Name)] {
		return ""
	}
	name, ok := constString(in.Args, 0)
	if !ok || !p.hasClass(normName(name)) || !strings.Contains(name, `\`) && strings.ToLower(name) == name {
		return "" // 'user' is the name of a parameter, not that of the class User
	}
	return normName(name)
}

// caseOf returns the enum that a call takes a case of, as in
// Suit::from($letter), or "". What it returns is one of the cases, whatever
// it is given.
func (p *program) caseOf(c *ir.Call) string {
	if c.Kind != ir.CallStatic || !strings.EqualFold(c.Name, "from") && !strings.EqualFold(c.Name, "tryFrom") {
		return ""
	}
	class := normName(c.Class)
	for _, info := range p.classes[class] {
		if info.decl.Kind != ir.ClassEnum {
			return ""
		}
	}
	if !p.hasClass(class) || len(p.findMethod(class, strings.ToLower(c.Name))) > 0 {
		return ""
	}
	return class
}
