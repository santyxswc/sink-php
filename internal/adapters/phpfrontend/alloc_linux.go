/*
 * @file alloc_linux.go
 * @brief Gives the parser back the memory functions of the C library.
 * @author Santiago Caicedo
 */

package phpfrontend

/*
#include <stddef.h>

// Weak, so that this package links on its own: the definition comes with the
// parser.
extern void ts_set_allocator(
	void *(*)(size_t), void *(*)(size_t, size_t), void *(*)(void *, size_t), void (*)(void *)
) __attribute__((weak));

static void sink_php_native_allocator(void) {
	if (ts_set_allocator) ts_set_allocator(NULL, NULL, NULL, NULL);
}
*/
import "C"

// The Go binding of tree-sitter routes every malloc and free of the C library
// through Go, only to call the C functions from there. Crossing over twice
// for each node of a syntax tree took a sixth of the time of a scan. The
// memory comes from the same place either way.
func init() { C.sink_php_native_allocator() }
