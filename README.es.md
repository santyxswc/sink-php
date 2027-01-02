# sink-php

[English](README.md) | **Español**

Análisis de taint interprocedimental para PHP y Laravel, distribuido como un único binario de Go, con salida SARIF.

El nombre viene del análisis de taint: un *sink* (sumidero) es la función peligrosa a la que nunca debe llegar un dato no confiable.

> **Estado: 1.0.** Sigue datos no confiables entre funciones, métodos y archivos, entiende Laravel y Blade, reporta siete tipos de falla con su traza completa y se integra a CI con SARIF y una GitHub Action. Los comandos, los archivos de reglas y la salida SARIF [se mantienen compatibles hasta la 2.0](docs/compatibility.md).

![sink-php reporta un XSS almacenado que cruza dos archivos y una tabla, y no reporta nada cuando la salida se escapa](docs/demo/demo.gif)

Un XSS almacenado que cruza dos archivos y una tabla de la base de datos, con su traza, y el escaneo después del arreglo. [Cómo funciona y qué salió mal en el camino](docs/writeup.es.md).

## Pruébalo

Para compilar necesitas Go y un compilador de C, porque el parser se enlaza con cgo.

```console
$ go build -o sink-php ./cmd/sink-php
```

Las versiones a partir de la v0.3.0 traen además un binario para Linux x86-64, construido por el flujo de publicación, con su SHA-256, una lista de materiales CycloneDX y atestaciones firmadas de ambos. Para comprobar una descarga contra el flujo que la construyó:

```console
$ sha256sum --check --ignore-missing checksums.txt
$ gh attestation verify sink-php_<versión>_linux_amd64.tar.gz --repo santyxswc/sink-php
```

Toma un archivo pequeño, `demo.php`:

```php
<?php
function find_user($db, $name) {
    return mysqli_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
}
$db = mysqli_connect('localhost', 'app', 'secret', 'shop');
find_user($db, $_GET['name']);
```

```console
$ ./sink-php scan demo.php
demo.php:3:12: Untrusted data from `$_GET["name"]` reaches `mysqli_query()` [php/sql-injection]
    return mysqli_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
      1. demo.php:6  user input enters through `$_GET["name"]`
      2. demo.php:6  passed to `find_user()`
      3. demo.php:3  reaches `mysqli_query()`

1 finding in 1 file
```

El hallazgo está en el sumidero y la traza numerada regresa hasta la fuente, pasando por la llamada.

El código de salida es 0 cuando no se reporta nada, 1 cuando hay hallazgos y 2 cuando el escaneo no pudo ejecutarse. Otras opciones:

```console
$ ./sink-php scan --format sarif -o results.sarif --stats ruta/al/proyecto
```

`--format sarif` escribe SARIF 2.1.0, `--format causes` muestra [los pasos que comparten más hallazgos](docs/design.md#causes), por donde conviene empezar en un proyecto grande, `--format candidates` lista en JSON [las funciones propias del proyecto por las que pasó el dato de cada hallazgo](docs/design.md#candidates), para que otra herramienta las ponga a prueba, `-o` guarda el reporte en un archivo y `--stats` imprime estadísticas del análisis en la salida de error. `--fail-on high` deja el código de salida 1 solo para hallazgos de severidad alta o crítica; el reporte sigue listando todos los hallazgos. `--no-suppressions` reporta los hallazgos que silencian los comentarios `sink-php:ignore`, útil cuando escaneas un cambio de otra persona. Se escanean los archivos que terminan en `.php`, `.phtml`, `.inc`, `.php3`, `.php4`, `.php5` y `.php7`. No se entra en los enlaces simbólicos ni en los directorios `vendor` y `node_modules`. La salida de error indica cuántas rutas se omitieron, `--stats` y el reporte SARIF las listan, y `--strict` hace que un escaneo que omitió alguna termine con código 2. Ejecuta `./sink-php scan --help` para ver el resto.

## Qué encuentra

```console
$ ./sink-php rules list
php/sql-injection                CWE-89   SQL injection
php/reflected-xss                CWE-79   Reflected cross-site scripting
php/command-injection            CWE-78   OS command injection
php/file-inclusion               CWE-98   File inclusion
php/path-traversal               CWE-22   Path traversal
php/code-injection               CWE-94   Code injection
php/unsafe-deserialization       CWE-502  Unsafe deserialization
```

Cada hallazgo lleva su traza, desde la fuente y por cada paso de propagación hasta el sumidero.

## Qué entiende

- **Entre piezas de código.** Funciones, métodos y llamadas estáticas, dentro de un archivo y entre archivos. Se siguen `include` y `require` cuando la ruta es constante o tiene un directorio constante.
- **Tipos de taint.** Un valor puede ser seguro para HTML y seguir siendo peligroso para SQL. `htmlspecialchars` limpia el tipo HTML y deja el tipo SQL; `intval` limpia ambos.
- **Sanitizadores.** Las funciones de escape y de conversión limpian los tipos que protegen. Las consultas preparadas no son sanitizadores: concatenar dentro de `prepare()` sigue siendo inyección.
- **Contexto de comillas en SQL.** `mysqli_real_escape_string` y `addslashes` protegen un valor solo entre comillas. `"WHERE n = '$id'"` queda limpio y `"WHERE id = $id"` se reporta, con un paso de traza que dice que el valor se colocó fuera de comillas.
- **Guardas de validación.** En la rama donde pasó una verificación, el valor se trata como seguro: `is_numeric` y las demás verificaciones de tipo, `in_array` contra una lista de confianza, una expresión regular anclada, la comparación con constantes.
- **Campos.** Los elementos de arreglos y las propiedades de objetos se siguen un nivel de profundidad.
- **Laravel.** Entrada de la petición, SQL crudo en `DB::` y los métodos `*Raw` del query builder, parámetros de acciones de controladores y los datos que se pasan a las vistas.
- **Blade.** Las plantillas se traducen a PHP línea por línea, así que `{!! !!}` se rastrea hasta la petición que produjo el valor.

Un ejemplo de Laravel de `testdata/cases/laravel_app`:

```php
// ProfileController.php
return view('profile.show', ['bio' => $request->input('bio')]);
```

```blade
{{-- show.blade.php --}}
<div class="bio">{!! $bio !!}</div>
```

```console
$ ./sink-php scan testdata/cases/laravel_app
...
testdata/cases/laravel_app/resources/views/profile/show.blade.php:6:28: Untrusted data from `->input()` reaches `echo` [php/reflected-xss]
    <div class="bio">{!! $bio !!}</div> {{-- expect: php/reflected-xss --}}
      1. testdata/cases/laravel_app/app/Http/Controllers/ProfileController.php:17  user input is returned by `->input()`
      2. testdata/cases/laravel_app/resources/views/profile/show.blade.php:6  reaches `echo`
```

## Usarlo en un proyecto

**Silenciar un hallazgo.** Pon un comentario en la línea del hallazgo o en la anterior. La razón después de `--` es para quien lea:

```php
// sink-php:ignore php/sql-injection -- the table name comes from a constant list
```

Sin ids de regla silencia todas las reglas de esa línea. `--no-suppressions` ignora estos comentarios.

**Reportar solo hallazgos nuevos.** Pasa el reporte SARIF de un escaneo anterior:

```console
$ ./sink-php scan --format sarif -o old.sarif .
$ ./sink-php scan --baseline old.sarif .
```

Los hallazgos que ya están en la línea base no se reportan. Las huellas (fingerprints) no dependen del número de línea, así que un hallazgo que cambió de lugar se sigue reconociendo.

**Agregar reglas del proyecto.** `--rules dir` carga archivos de reglas además de los incluidos y se puede repetir. Un sumidero propio:

```yaml
version: 1
sinks:
  - id: app.run-report
    function: run_report
    arg: 0
    kind: sql
```

Valida los archivos con `./sink-php rules validate ruta/a/reglas`, que reporta el primer problema como `archivo:línea:columna`. Los paquetes de `rules/` muestran las demás entradas: fuentes, sanitizadores y guardas.

**GitHub Action.** Compila el analizador en el runner, escanea el repositorio y sube el SARIF a code scanning. Fija un commit o una etiqueta, no una rama.

```yaml
name: sink-php
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: santyxswc/sink-php@<commit-o-etiqueta>
```

Entradas: `path` (por defecto `.`), `rules` (directorio de reglas del proyecto), `sarif` (ruta del reporte, por defecto `sink-php.sarif`), `upload` (por defecto `true`), `fail-on` (`any`, `low`, `medium`, `high` o `critical`; el valor por defecto, `none`, nunca hace fallar el paso) y `suppressions` (`false` reporta los hallazgos que los comentarios `sink-php:ignore` silencian, para escanear pull requests de terceros) y `strict` (`true` hace fallar el paso cuando se omitió un archivo o su análisis quedó incompleto). Salidas: `sarif` y `findings`, el número de hallazgos.

## Por qué otro analizador

- CodeQL, el motor detrás del code scanning nativo de GitHub, no soporta PHP.
- Semgrep Community Edition limita el seguimiento de taint a una sola función.
- Psalm hace análisis de taint de programa completo para PHP y es la referencia con la que se mide este proyecto.

sink-php no pretende ser el primero. Sus metas son más acotadas:

- Un solo binario, sin runtime de PHP ni instalación de Composer para escanear un proyecto.
- Un modelo de Laravel que conecta controladores con vistas Blade, de modo que `{!! $name !!}` se rastrea hasta la petición que lo produjo.
- Hallazgos que se explican solos: la ruta completa de la fuente al sumidero, en la terminal y en Code Scanning.
- Un benchmark reproducible que publica dónde falla la herramienta, no solo dónde acierta.

## Cómo funciona

```mermaid
flowchart LR
    A[Archivos PHP y Blade] --> B[Frontend<br/>tree-sitter,<br/>Blade a PHP]
    B --> C[IR de tres direcciones]
    C --> D[CFG por función]
    D --> E[Motor de taint<br/>resúmenes, grafo de llamadas,<br/>includes]
    R[Reglas YAML] --> E
    E --> F[Filtros<br/>supresiones, línea base]
    F --> G[Texto y SARIF]
```

Las decisiones que dan forma al análisis:

- **El taint tiene tipos.** Un valor puede estar contaminado para `sql`, para `html` o para ambos. `htmlspecialchars` limpia `html` y deja `sql`; `intval` limpia ambos. Una sola bandera de "saneado" pasaría por alto `htmlspecialchars($_GET['q'])` dentro de una consulta SQL.
- **Los sumideros son posiciones de argumento.** En `prepare($sql)` la cadena de la consulta es un sumidero y los parámetros enlazados no.
- **Resúmenes de funciones.** Cada función se resume una vez (qué parámetro llega a qué sumidero o al valor de retorno) y el resumen se aplica en cada llamada, de abajo hacia arriba en el grafo de llamadas.
- **Blade se compila a PHP.** Las plantillas se bajan a PHP conservando los números de línea y las analiza el mismo flujo. Una vista se analiza como código de nivel de archivo que recibe como variables las claves de los datos pasados a `view()`.
- **Las reglas son datos.** Fuentes, sumideros, sanitizadores y guardas viven en YAML. Agregar un CWE no debería requerir tocar el motor.

## Resultados

Cada hallazgo en DVWA se revisó a mano. La precisión, la cobertura (recall) y la causa de cada fallo se publican en [docs/evaluation.md](docs/evaluation.md). En rendimiento, el código fuente del framework Laravel (3.217 archivos, unas 590.000 líneas) se escanea en unos 2,5 segundos con unos 950 MB en un equipo de escritorio de 8 núcleos, con 0 hallazgos.

Psalm 7.44.0 y Semgrep Community Edition 1.190.0 se ejecutaron sobre el mismo commit de DVWA y se puntuaron contra una misma lista de 65 ubicaciones vulnerables, leídas a mano. Precisión y cobertura (recall): sink-php 84,9% y 95,4%, Psalm 53,2% y 38,5%, Semgrep CE 71,4% y 30,8%. Ni Psalm ni Semgrep CE reportan una ubicación de la lista que sink-php no encuentre; las tres que sink-php no encuentra son XSS de DOM, que ninguna de las herramientas reporta. Un escaneo de DVWA tarda 0,08 s con sink-php, 2,1 s con Semgrep CE y 8,6 s con Psalm (mediana de tres ejecuciones). DVWA es además el objetivo contra el que sink-php se fue mejorando, versión tras versión, así que su recall ahí es una cota superior; las otras dos herramientas corrieron con su configuración por defecto. El benchmark se ejecuta con un solo comando, `bench/run.sh`; las tablas y su lectura están en [docs/evaluation.md](docs/evaluation.md#comparison-with-psalm-and-semgrep).

El analizador también se ejecuta sobre ocho vulnerabilidades publicadas y corregidas de proyectos PHP de código abierto: Pheditor, PrivateBin, YOURLS, Codiad, TorrentPier (dos), MantisBT y Admidio. El flujo del aviso se reporta en las 8 versiones vulnerables. En 1 de ellas (Codiad) lleva el nombre de otra fuente. La versión corregida queda en silencio en ese flujo en 5 de 8; en las otras tres la corrección es una comprobación o un reemplazo de texto que el analizador no entiende, u otro campo de la petición sigue llegando al mismo comando. Los casos se eligieron entre fallos que el analizador podía alcanzar, así que estas cifras describen flujos que debe manejar y no estiman su cobertura (recall). Las reproducciones se ejecutan como pruebas y el corpus da la causa de cada fallo: [testdata/cves/README.md](testdata/cves/README.md).

## Limitaciones

sink-php no es sólido (sound) ni pretende serlo. Cero hallazgos no significa que el código sea seguro. Vacíos conocidos:

- Los flujos de segundo orden se siguen por `$_SESSION` y por las tablas de la base de datos cuyos `INSERT`, `UPDATE` y `SELECT` están escritos en el código. Las sentencias preparadas se siguen dentro de una función. No se siguen por constructores de consultas, ORM ni archivos.
- No analiza XSS en el DOM ni JavaScript.
- No se sigue el contexto HTML. El contexto de comillas en SQL se lee solo donde una cadena se construye con `.`, `.=` o interpolación: `sprintf`, `str_replace` y `strtr` no se leen, así que un valor escapado para una cadena entre comillas y colocado por ellas se trata como seguro. Solo cuentan las comillas simples y dobles, y los comentarios SQL no se interpretan.
- Entiende la validación hecha con las comprobaciones de PHP o con una función del programa que compruebe un parámetro o un elemento de la petición, también si la respuesta se guarda en una variable. No sigue una respuesta guardada en una propiedad o en un array.
- Las funciones dinámicas se aproximan: `$$x`, `eval`, reflexión, llamadas dinámicas e includes sin directorio constante.
- No se siguen referencias ni alias (`&$x`), salvo los parámetros por referencia y el `foreach` por referencia.
- Laravel es el único framework modelado.
- De un objeto que sale de un contenedor de servicios solo se ve lo que su constructor toma de la petición.
- La precisión en aplicaciones grandes es baja. En muestras al azar de hallazgos en dos proyectos reales, comprobados uno a uno en el código, ninguno de 60 era real en la v0.5.0, 3 de 60 a mitad de camino hacia la v0.6.0 y 11 de 60 (18 %) después de ella. Esos dos proyectos sirvieron además para mejorar la herramienta. En otros cuatro que no se usaron para eso, ninguno de 120 era real: 60 en FreshRSS y Piwigo, y 60 en Cacti y osTicket. Los hallazgos pasaron de 1459 a 35 en un proyecto y de 721 a 56 en el otro; lo que queda sigue siendo sobre todo ruido, [con sus causas](docs/evaluation.md#large-real-projects) (en inglés).

Consulta [docs/design.md](docs/design.md) y [docs/evaluation.md](docs/evaluation.md) para la lista completa.

## Hoja de ruta

Hecho:

- CLI, parsing con tree-sitter, salida SARIF y la primera subida a Code Scanning (v0.1.0).
- IR de tres direcciones, grafos de flujo de control y análisis de taint entre funciones, métodos y archivos, con trazas.
- Siete reglas, guardas de validación y paquetes de reglas del proyecto.
- Fuentes y sumideros de Laravel, traducción de Blade y flujos de controlador a vista.
- Comentarios de supresión, línea base, huellas y la GitHub Action.
- Evaluación sobre DVWA.
- Contexto de comillas en SQL para las funciones de escape.
- Benchmark contra Psalm y Semgrep CE sobre DVWA y sobre las reproducciones de CVE.
- Flujos de segundo orden por la sesión y por las tablas de la base de datos, también con sentencias preparadas.
- Releases con checksums, lista de materiales y atestaciones firmadas.
- Comandos, formato de reglas y salida SARIF compatibles hasta la 2.0 (v1.0.0).

Siguiente:

- Benchmark contra Psalm y Semgrep CE sobre el código publicado de los proyectos de las CVE.
- Flujos de segundo orden por constructores de consultas.
- Precisión en aplicaciones grandes.

## Documentación

- [docs/writeup.es.md](docs/writeup.es.md): cómo funciona la herramienta, en una sola lectura, con los errores del camino.
- [docs/design.md](docs/design.md): la IR y el análisis de taint.
- [docs/evaluation.md](docs/evaluation.md): resultados sobre DVWA y la comparación con Psalm y Semgrep.
- [bench/README.md](bench/README.md): el benchmark de comparación, cómo ejecutarlo y cómo puntúa.
- [docs/rules.md](docs/rules.md): cómo escribir archivos de reglas.
- [docs/compatibility.md](docs/compatibility.md): qué se mantiene hasta la versión 2.0 y qué puede cambiar en cualquier versión.
- [docs/threat-model.md](docs/threat-model.md): en qué confía la herramienta, qué hace con entrada hostil y de qué no protege.
- [testdata/cves/README.md](testdata/cves/README.md): el corpus de vulnerabilidades publicadas, con resultados y la causa de cada fallo.
- [docs/adr/](docs/adr/): registros de decisiones de arquitectura.
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)

## Uso responsable

Ejecuta sink-php sobre código propio o que estés autorizado a evaluar. Reproduce cualquier hallazgo solo en tu propio entorno, repórtalo en privado a los mantenedores y no publiques detalles antes de que exista un parche. Probar sistemas sin autorización puede ser delito; en Colombia, la Ley 1273 de 2009 tipifica el acceso abusivo y la interceptación de datos.

## Licencia

Apache-2.0. Consulta [LICENSE](LICENSE).
