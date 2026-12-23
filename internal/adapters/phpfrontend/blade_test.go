/*
 * @file blade_test.go
 * @brief Tests of the Blade translator: one golden case per construct, properties over tricky input, parsing of a
 * realistic translated template, pathological input sizes and a fuzz target.
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// bladeCases maps Blade input to its expected PHP translation.
var bladeCases = []struct {
	name, in, want string
}{
	// Echoes and comments.
	{"escaped echo", `<p>{{ $name }}</p>`, `<p><?php echo e( $name ); ?></p>`},
	{"raw echo", `{!! $bio !!}`, `<?php echo  $bio ; ?>`},
	{"multi-line echo", "{{\n  $a\n}}x", "<?php echo e(\n  $a\n); ?>x"},
	{"closer inside string", `{{ "}}" }}`, `<?php echo e( "}}" ); ?>`},
	{"raw closer inside string", `{!! '!!}' !!}`, `<?php echo  '!!}' ; ?>`},
	{"unbalanced quote falls back to first closer", `{{ $a' }} b`, `<?php echo e( $a' ); ?> b`},
	{"comment", "a{{-- x\ny --}}b", "a\nb"},
	{"comment hides echo", `{{-- {{ $x }} --}}`, ``},
	{"unterminated echo", `{{ $a`, `{{ $a`},
	{"blank echo", `{{  }}`, `{{  }}`},
	{"escaped echo is literal", `@{{ $x }}`, `{{ $x }}`},
	{"escaped raw echo is literal", `@{!! $x !!}`, `{!! $x !!}`},
	{"escaped directive", `@@if($a)`, `@if($a)`},
	{"verbatim", "@verbatim {{ $a }}\n@if($b) @endverbatim{{ $c }}", " {{ $a }}\n@if($b) <?php echo e( $c ); ?>"},
	{"unterminated verbatim", `@verbatim {{ $a }}`, `@verbatim <?php echo e( $a ); ?>`},

	// PHP.
	{"php block", "@php\n$a = 1;\n@endphp", "<?php \n$a = 1;\n ?>"},
	{"php inline", `@php($a = f(1))`, `<?php $a = f(1); ?>`},
	{"inject", `@inject('menu', 'App\Menu')`, `<?php $menu = app( 'App\Menu'); ?>`},
	{"inject by class", `@inject("menu", \App\Menu::class)x`, `<?php $menu = app( \App\Menu::class); ?>x`},
	{"inject without a name", `@inject($a, $b)x`, `x`},
	{"unterminated php block", `@php $a`, `@php $a`},
	{"raw php untouched", `<?php echo "{{ $x }} @if(1)"; ?>{{ $y }}`, `<?php echo "{{ $x }} @if(1)"; ?><?php echo e( $y ); ?>`},
	{"short echo untouched", `<?= $a ?>{{ $b }}`, `<?= $a ?><?php echo e( $b ); ?>`},
	{"raw php string with close tag", `<?php $s = '?>'; ?>{{ $b }}`, `<?php $s = '?>'; ?><?php echo e( $b ); ?>`},
	{"raw php comment ends at close tag", `<?php // x ?>{{ $b }}`, `<?php // x ?><?php echo e( $b ); ?>`},
	{"unterminated raw php", "<?php echo 1;\n{{ $a }}", "<?php echo 1;\n{{ $a }}"},

	// Conditionals.
	{"if chain", `@if($a)A @elseif($b)B @else C @endif`,
		`<?php if ($a): ?>A <?php elseif ($b): ?>B <?php else: ?> C <?php endif; ?>`},
	{"if with space and string paren", `@if (str_contains($a, ')'))x @endif`,
		`<?php if (str_contains($a, ')')): ?>x <?php endif; ?>`},
	{"if escaped quote", `@if($a == 'it\'s)')x @endif`, `<?php if ($a == 'it\'s)'): ?>x <?php endif; ?>`},
	{"unclosed if", `@if($a x`, `@if($a x`},
	{"if without args", `@if x`, `@if x`},
	{"unless", `@unless($a)x @endunless`, `<?php if (!($a)): ?>x <?php endif; ?>`},
	{"isset", `@isset($a['k'])x @endisset`, `<?php if (isset($a['k'])): ?>x <?php endif; ?>`},
	{"empty block", `@empty($list)x @endempty`, `<?php if (empty($list)): ?>x <?php endif; ?>`},
	{"empty outside forelse", `@empty x`, `@empty x`},
	{"auth", `@auth('admin')x @endauth`, `<?php if ($__cond): ?>x <?php endif; ?>`},
	{"guest", `@guest x @endguest`, `<?php if ($__cond): ?> x <?php endif; ?>`},
	{"production", `@production x @endproduction`, `<?php if ($__cond): ?> x <?php endif; ?>`},
	{"env", `@env(['local', 'staging'])x @endenv`, `<?php if ($__cond): ?>x <?php endif; ?>`},
	{"can else", "@can('edit', $post)\na\n@elsecan('view', $post)\nb\n@endcan",
		"<?php if ($__cond): ?>\na\n<?php elseif ($__cond): ?>\nb\n<?php endif; ?>"},
	{"cannot", `@cannot('x')y @endcannot`, `<?php if ($__cond): ?>y <?php endif; ?>`},
	{"canany", `@canany(['a', 'b'])y @endcanany`, `<?php if ($__cond): ?>y <?php endif; ?>`},
	{"error", `@error('email'){{ $message }}@enderror`,
		`<?php if ($__cond): ?><?php echo e( $message ); ?><?php endif; ?>`},
	{"once", `@once x @endonce`, `<?php if ($__cond): ?> x <?php endif; ?>`},
	{"hasSection", `@hasSection('nav')x @endif`, `<?php if ($__cond): ?>x <?php endif; ?>`},
	{"sectionMissing", `@sectionMissing('nav')x @endif`, `<?php if ($__cond): ?>x <?php endif; ?>`},

	// Loops.
	{"foreach destructuring", `@foreach($items as [$a, $b]){{ $a }}@endforeach`,
		`<?php foreach ($items as [$a, $b]): ?><?php echo e( $a ); ?><?php endforeach; ?>`},
	{"forelse with empty", "@forelse($users as $u)\n{{ $u }}\n@empty\nnone\n@endforelse",
		"<?php foreach ($users as $u): ?>\n<?php echo e( $u ); ?>\n<?php endforeach; if (empty($__forelse)): ?>\nnone\n<?php endif; ?>"},
	{"forelse without empty", `@forelse($u as $x)a @endforelse`, `<?php foreach ($u as $x): ?>a <?php endforeach; ?>`},
	{"forelse nested foreach before empty",
		`@forelse($a as $x)@foreach($x as $y)@endforeach @empty n @endforelse`,
		`<?php foreach ($a as $x): ?><?php foreach ($x as $y): ?><?php endforeach; ?> <?php endforeach; if (empty($__forelse)): ?> n <?php endif; ?>`},
	{"for", `@for($i = 0; $i < 3; $i++)x @endfor`, `<?php for ($i = 0; $i < 3; $i++): ?>x <?php endfor; ?>`},
	{"while", `@while($a)x @endwhile`, `<?php while ($a): ?>x <?php endwhile; ?>`},
	{"break and continue", `@break @break($a) @continue @continue($b)`,
		`<?php break; ?> <?php if ($a) break; ?> <?php continue; ?> <?php if ($b) continue; ?>`},

	// Switch.
	{"switch", "@switch($t)\n  @case(1)\n    One\n    @break\n  @default\n    Other\n@endswitch",
		"<?php switch ($t):\n case 1: ?>\n    One\n    <?php break; ?>\n  <?php default: ?>\n    Other\n<?php endswitch; ?>"},
	{"switch default first", `@switch($t) {{-- c --}} @default x @endswitch`,
		`<?php switch ($t): default: ?> x <?php endswitch; ?>`},
	{"switch text before case", `@switch($t) x @case(1)@endswitch`,
		`<?php switch ($t): ?>x <?php case 1: ?><?php endswitch; ?>`},
	{"switch at end of input", `@switch($t)`, `<?php switch ($t): ?>`},

	// Includes and layouts.
	{"include", `@include('user.card', ['user' => $u])`, `<?php echo __blade_include('user.card', ['user' => $u])->render(); ?>`},
	{"include multi-line", "@include('v', [\n  'a' => $b,\n])x", "<?php echo __blade_include('v', [\n  'a' => $b,\n])->render(); ?>x"},
	{"includeIf", `@includeIf('v')`, `<?php echo __blade_include('v')->render(); ?>`},
	{"includeWhen", `@includeWhen($ok, 'v', ['a' => $b])`, `<?php if ($ok) echo __blade_include( 'v', ['a' => $b])->render(); ?>`},
	{"includeUnless", `@includeUnless($ok, 'v')`, `<?php if (!($ok)) echo __blade_include( 'v')->render(); ?>`},
	{"includeWhen multi-line condition", "@includeWhen(f($a,\n$b), 'v')x", "<?php if (f($a,\n$b)) echo __blade_include( 'v')->render(); ?>x"},
	{"includeFirst", `@includeFirst(['a', 'b'], ['x' => $y])`, `<?php echo __blade_include(['a', 'b'], ['x' => $y])->render(); ?>`},
	{"each", `@each('item', $items, 'item')`, `<?php echo view('item', [ 'item' => $items])->render(); ?>`},
	{"each with empty view", `@each('item', $items, 'item', 'none')`,
		`<?php echo view('item', [ 'item' => $items])->render(); echo view( 'none')->render(); ?>`},
	{"extends", `@extends('layouts.app')`, `<?php echo __blade_include('layouts.app')->render(); ?>`},
	{"component", `@component('alert', ['t' => $t])x @endcomponent`, `<?php echo view('alert', ['t' => $t])->render(); ?>x `},
	{"slot", `@slot('title')T @endslot`, `T `},

	// Sections and stacks.
	{"section inline", `@section('title', $page->title)`, `<?php echo e( $page->title); ?>`},
	{"section block", "@section('content')\n{{ $a }}\n@endsection", "\n<?php echo e( $a ); ?>\n"},
	{"section show stop overwrite append", `@section('a')x @show @section('b')y @stop @section('c')z @overwrite @section('d')w @append`, `x  y  z  w `},
	{"yield default", `@yield('title', $default)`, `<?php echo e( $default); ?>`},
	{"yield", `@yield('content')`, ``},
	{"push", `@push('scripts')<script>{{ $a }}</script>@endpush`, `<script><?php echo e( $a ); ?></script>`},
	{"prepend", `@prepend('s')x @endprepend`, `x `},
	{"markers", `@stack('scripts') @csrf @method('PUT') @parent @props(['a' => 1])`, `    `},
	{"multi-line marker", "@props([\n  'a' => 1,\n])x", "\n\nx"},
	{"fragment", `@fragment('f')x @endfragment`, `x `},
	{"session", `@session('status')x @endsession`, `<?php if ($__cond): ?>x <?php endif; ?>`},

	// Output helpers.
	{"json", `@json($data)`, `<?php echo json_encode($data); ?>`},
	{"js", `@js($data)`, `<?php echo json_encode($data); ?>`},
	{"class and style", `<a @class(['x' => $y]) @style(['c' => $d])>`, `<a  >`},
	{"form state", `@checked($a)@selected($b)@disabled($c)@readonly($d)@required($e)`, ``},
	{"lang", `@lang('messages.hi')`, `<?php echo e(__('messages.hi')); ?>`},
	{"choice", `@choice('apples', 3)`, `<?php echo e(__('apples', 3)); ?>`},
	{"dd and dump", `@dd($a)@dump($b)`, `<?php dump($a); ?><?php dump($b); ?>`},
	{"unset", `@unset($a)`, `<?php unset($a); ?>`},

	// Literal text.
	{"email address", `mail user@example.com`, `mail user@example.com`},
	{"css at rules", `@media screen { @import url(x); } @font-face {} @keyframes k {}`,
		`@media screen { @import url(x); } @font-face {} @keyframes k {}`},
	{"unknown directive", `@custom($x) @click="go()"`, `@custom($x) @click="go()"`},
	{"directive glued to word", `a@if($b)`, `a@if($b)`},
	{"component tag", `<x-alert :message="$msg" />{{ $m }}`, `<x-alert :message="$msg" /><?php echo e( $m ); ?>`},
	{"echo in script", `<script>var a = {{ $a }};</script>`, `<script>var a = <?php echo e( $a ); ?>;</script>`},
}

func TestBladeToPHP(t *testing.T) {
	for _, tc := range bladeCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(bladeToPHP([]byte(tc.in))); got != tc.want {
				t.Errorf("bladeToPHP(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// bladeCorpus holds tricky inputs for the property tests, beyond the table cases.
var bladeCorpus = []string{
	"", "@", "@@", "{", "{{", "{!!", "}}", "@(", "@if(", "@if((((", "{{--", "--}}", "<?php", "<?", "<?=",
	"@switch($x)\n\n", "@switch($x)\n@case(1)\n@case(2)\n@endswitch", "@endforelse@empty@endif@endswitch",
	"{{ '\n' }}\n{!! \"\n\" !!}\n", "{{ $a ?? '}}' }}}}", "@if('\n)\n')\n@endif", "@foreach(\n$a as $b\n)\n@endforeach",
	"\xff\xfe{{ \xc3( }}\x00@if(\x80)", "@php\n@if($a)\n{{ $b }}\n@endphp", "@verbatim\n{{\n@endverbatim",
	"@each('v',\n$items,\n'item',\n'empty')", "@section('t',\n$x\n)\n", "@yield(\n'a',\n$b)",
	"@includeUnless(\n$a,\n'v'\n)", "{{ \"\\\"}}\" }}", "<?php /* ?> */ ?>\n{{ $a }}", "<?php # ?>\n{{ $a }}",
	"@{{ x\n}}", "@{!! y\n!!}", "@@{{ $a }}", "a @json(['a' => \"x)\"])", "@include('a', ['k' => fn() => (1)])",
}

// htmlParts returns the parts of a translated template outside PHP tags.
func htmlParts(out []byte) []byte {
	var html []byte
	for i := 0; i < len(out); {
		k := bytes.Index(out[i:], []byte("<?"))
		if k < 0 {
			return append(html, out[i:]...)
		}
		html = append(html, out[i:i+k]...)
		i += k + 2
		var quote byte
		for i < len(out) {
			c := out[i]
			switch {
			case quote != 0 && c == '\\':
				i++
			case quote != 0 && c == quote:
				quote = 0
			case quote == 0 && (c == '\'' || c == '"'):
				quote = c
			case quote == 0 && c == '?' && i+1 < len(out) && out[i+1] == '>':
				i += 2
				goto next
			}
			i++
		}
	next:
	}
	return html
}

// hasLiteralBlade reports whether in holds Blade text that is deliberately left as literal text.
func hasLiteralBlade(in string) bool {
	for _, marker := range []string{"@verbatim", "@{{", "@{!!", "<?", "@@"} {
		if strings.Contains(in, marker) {
			return true
		}
	}
	return strings.Count(in, "{{") > strings.Count(in, "}}") || strings.Count(in, "{!!") > strings.Count(in, "!!}") ||
		strings.Contains(in, "{{ }}") || strings.Contains(in, "{{  }}")
}

func TestBladeProperties(t *testing.T) {
	inputs := append([]string(nil), bladeCorpus...)
	for _, tc := range bladeCases {
		inputs = append(inputs, tc.in)
	}
	for _, in := range inputs {
		out := bladeToPHP([]byte(in))
		if got, want := bytes.Count(out, []byte{'\n'}), strings.Count(in, "\n"); got != want {
			t.Errorf("bladeToPHP(%q) has %d line breaks, want %d:\n%q", in, got, want, out)
		}
		if hasLiteralBlade(in) {
			continue
		}
		if html := htmlParts(out); bytes.Contains(html, []byte("{{")) || bytes.Contains(html, []byte("{!!")) {
			t.Errorf("bladeToPHP(%q) left an echo untranslated:\n%q", in, out)
		}
	}
}

// bladeLayout is a realistic template mixing most constructs.
const bladeLayout = `@extends('layouts.app')

@section('title', $user->name)

@section('content')
    {{-- Profile header --}}
    <h1>{{ $user->name }}</h1>
    <div class="bio">{!! $bio !!}</div>

    @php
        $count = count($posts);
    @endphp

    @foreach($posts as $post)
        @if($post->published)
            <a href="{{ route('posts.show', $post) }}">{{ $post->title }}</a>
        @elseif($post->draft)
            <em>draft</em>
        @else
            <span>{!! $post->summary !!}</span>
        @endif
    @endforeach

    @forelse($comments as $comment)
        @include('comments.item', ['comment' => $comment])
    @empty
        <p>No comments.</p>
    @endforelse

    @switch($user->role)
        @case('admin')
            <b>Admin</b>
            @break
        @default
            <i>{{ $user->role }}</i>
    @endswitch

    @auth
        <script>var data = @json($settings);</script>
    @endauth
@endsection
`

func TestBladeTranslationParses(t *testing.T) {
	out := bladeToPHP([]byte(bladeLayout))
	if got, want := bytes.Count(out, []byte{'\n'}), strings.Count(bladeLayout, "\n"); got != want {
		t.Fatalf("got %d line breaks, want %d", got, want)
	}
	w := newWorker(t)
	res := analyze(t, w, string(out))
	if res.ErrorNodes+res.MissingNodes != 0 {
		t.Fatalf("translation does not parse (%d errors, %d missing):\n%s", res.ErrorNodes, res.MissingNodes, out)
	}
	verify(t, res.IR)
	var dump bytes.Buffer
	if err := res.IR.WriteText(&dump); err != nil {
		t.Fatal(err)
	}
	ir := dump.String()
	for _, want := range []string{
		"echo($bio)",
		"call e($user->name)",
		"call __blade_include(\"comments.item\"",
		"call __blade_include(\"layouts.app\")",
		"call json_encode($settings)",
	} {
		if !strings.Contains(ir, want) {
			t.Errorf("IR lacks %q:\n%s\n--- translation ---\n%s", want, ir, out)
		}
	}
	if strings.Count(ir, "echo(") < 6 {
		t.Errorf("expected at least six echo statements:\n%s", ir)
	}
}

func TestBladeLinesOfConstructs(t *testing.T) {
	out := bladeToPHP([]byte(bladeLayout))
	inLines := strings.Split(bladeLayout, "\n")
	outLines := strings.Split(string(out), "\n")
	for n, line := range inLines {
		for _, marker := range []string{"$bio", "$post->title", "$comment", "$settings", "$count"} {
			if strings.Contains(line, marker) && !strings.Contains(outLines[n], marker) {
				t.Errorf("line %d: %q moved; output line is %q", n+1, marker, outLines[n])
			}
		}
	}
}

func TestBladePathologicalInputIsFast(t *testing.T) {
	const n = 100_000
	inputs := map[string]string{
		"at":            strings.Repeat("@", n),
		"open echo":     strings.Repeat("{{", n),
		"open raw echo": strings.Repeat("{!!", n),
		"open comment":  strings.Repeat("{{--", n),
		"open if":       strings.Repeat("@if(", n),
		"open if quote": strings.Repeat("@if('", n),
		"if quote echo": strings.Repeat("@if(' {{ ", n) + "}}",
		"echo quote":    strings.Repeat("{{ ' }}", n),
		"echo dquote":   strings.Repeat("{{ x\" }}", n) + "'",
		"nested parens": "@if" + strings.Repeat("(", n) + strings.Repeat(")", n),
		"open php":      strings.Repeat("@php ", n),
		"open verbatim": strings.Repeat("@verbatim ", n),
		"quotes":        strings.Repeat("'\"", n),
		"switch":        strings.Repeat("@switch($a)", n),
		"if blocks":     strings.Repeat("@if($a)", n) + strings.Repeat("@endif", n),
	}
	for name, in := range inputs {
		start := time.Now()
		out := bladeToPHP([]byte(in))
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("%s: took %v", name, elapsed)
		}
		if bytes.Count(out, []byte{'\n'}) != strings.Count(in, "\n") {
			t.Errorf("%s: line count changed", name)
		}
	}
}

// FuzzBladeToPHP checks that the translation is total and keeps every line where it was.
func FuzzBladeToPHP(f *testing.F) {
	for _, tc := range bladeCases {
		f.Add([]byte(tc.in))
	}
	for _, in := range bladeCorpus {
		f.Add([]byte(in))
	}
	f.Add([]byte(bladeLayout))
	f.Fuzz(func(t *testing.T, src []byte) {
		out := bladeToPHP(src)
		if got, want := bytes.Count(out, []byte{'\n'}), bytes.Count(src, []byte{'\n'}); got != want {
			t.Fatalf("bladeToPHP(%q) has %d line breaks, want %d:\n%q", src, got, want, out)
		}
	})
}
