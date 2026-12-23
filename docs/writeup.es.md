# Seguir un valor a través de una aplicación PHP

[English](writeup.md) | **Español**

Por Santiago Caicedo, diciembre de 2026. Escrito para sink-php 1.0.0.

Este es un formulario de registro y una lista de miembros:

```php
<?php // shop/signup.php
$db = new mysqli('localhost', 'app', 'secret', 'shop');
$name = $db->real_escape_string($_POST['name']);
$db->query("INSERT INTO members (name) VALUES ('$name')");
```

```php
<?php // shop/members.php
$db = new mysqli('localhost', 'app', 'secret', 'shop');
$rows = $db->query("SELECT name FROM members");
while ($row = $rows->fetch_assoc()) {
    echo "<li>" . $row['name'] . "</li>";
}
```

Cada archivo por separado parece correcto. El primero escapa la entrada, así que no hay inyección SQL. El segundo no lee ninguna entrada. Juntos forman un cross-site scripting almacenado: escapar para SQL no le hace nada a `<script>`, y la base de datos devuelve el texto tal como se envió.

![sink-php reporta el XSS almacenado con su traza, y no reporta nada cuando la salida se escapa](demo/demo.gif)

Para reportarlo, una herramienta tiene que saber que un nombre escapado para SQL sigue siendo peligroso en HTML, y que una tabla conecta dos archivos que nunca se llaman entre sí. Así lo hace `sink-php`, y esto fue lo que salió mal en el camino.

## El recorrido

1. **Leer.** tree-sitter lee el PHP. Siempre devuelve un árbol, incluso con código roto, y las plantillas Blade se traducen antes a PHP.
2. **Simplificar.** Cada función se convierte en un grafo de bloques de instrucciones simples: `$a = b($c) . $d` pasa a ser una llamada, una concatenación y una asignación. El resto del programa nunca ve la sintaxis de PHP.
3. **Analizar.** Cada variable guarda un conjunto de hechos, como «viene de `$_POST['name']` en la línea 3, peligroso para HTML y para la shell». Las instrucciones mueven esos hechos hasta que nada cambia. Cada función obtiene un resumen, para que quien la llama no la analice de nuevo.
4. **Reportar.** Un hecho que llega a una función que no debe recibirlo se convierte en un hallazgo, con todos los pasos que dio.

[design.md](design.md) (en inglés) lo describe completo.

## La contaminación no es sí o no

El diseño más simple marca un valor como contaminado o limpio, y un sanitizador lo limpia. Ese diseño no ve la falla de arriba: `real_escape_string` limpiaría el nombre para siempre.

Por eso un hecho lleva los *tipos* de peligro que le quedan. `real_escape_string` quita el de SQL y deja el de HTML. `htmlspecialchars` hace lo contrario. Cada destino peligroso pregunta solo por su propio tipo.

Ni siquiera eso alcanzó. DVWA tiene esto en su nivel medio, aquí resumido:

```php
$id = mysqli_real_escape_string($db, $_POST['id']);
$query = "SELECT first_name FROM users WHERE user_id = $id;";
```

No hay comillas alrededor de `$id`, así que `1 OR 1=1` atraviesa el escape intacto. Un valor escapado solo es seguro entre comillas. El análisis ahora sigue si la cadena que se construye tiene una comilla abierta en el punto donde cae el valor, y le devuelve el tipo SQL cuando no la tiene.

## Datos que sobreviven a la petición

Una aplicación web son muchos programas cortos que comparten una sesión y una base de datos. Seguir llamadas e includes se detiene al final de cada uno.

Para la sesión, una escritura en `$_SESSION['id']` en cualquier archivo se guarda bajo esa clave, y una lectura de la clave en cualquier otro archivo la recupera. Las aplicaciones reales rara vez lo escriben tan claro. La clave suele armarse por partes, como `'page_' . $id`, así que también se guarda el texto con el que empieza. Y la escritura suele estar dentro de una función auxiliar como `recordar($valor)`, así que el resumen de cada función dice qué guarda para quien la llama.

Para la base de datos, el análisis lee el texto de las consultas. Un `INSERT` o un `UPDATE` guarda los hechos que escribe por tabla y columna; un `SELECT` devuelve lo que contienen sus columnas. El escape de SQL se deshace al guardar, porque la base de datos almacena el texto original.

Es una aproximación. No sabe qué petición llegó primero ni si la fila se borró. Supone que lo que se puede guardar se puede leer, que es la suposición útil cuando se buscan fallas. No lee constructores de consultas ni ORM, y sigue una sentencia preparada solo dentro de una función.

## Cuatro errores

**Un hallazgo correcto con la traza equivocada.** Un hallazgo de DVWA se marcó primero como falso positivo porque su traza pasaba por `htmlspecialchars`. La falla era real. Dos caminos llegaban a la misma línea, uno escapado y otro no, y al unirse el análisis conservaba la explicación del que no era. Una traza que no se sostiene hace que se descarte una falla real, así que era tan grave como no encontrarla.

**Una idea precisa aplicada con demasiada amplitud.** Una base de datos cita en su error la parte de la consulta que falló, así que imprimir `$e->getMessage()` puede devolver la petición a la página. La primera versión marcaba toda la excepción como contaminada. Encontró los tres casos de DVWA y añadió 550 hallazgos en Admidio, cuya clase de base de datos captura todas las consultas y pasa la excepción a otras partes. Ahora solo se contamina el mensaje, en la función que captura: los tres casos siguen y los 550 desaparecieron.

**Un límite que servía hasta que dejó de servir.** Los arreglos se siguen clave por clave hasta un número fijo de claves, y después se tratan como un solo valor. En un arreglo local casi nunca importa. En la sesión de una aplicación grande significaba que una clave contaminada las contaminaba todas. La sesión necesitó su propio almacén sin ese límite.

**Medir donde ya había mirado.** Después de varias rondas de correcciones sobre dos proyectos reales, una muestra al azar de sus hallazgos tuvo 11 fallas reales en 60. Era tentador llamar a eso la precisión de la herramienta. Luego tomé una muestra en dos proyectos que nunca había visto, y ninguno de 60 era real. Corregí lo que encontré, probé con otros dos, y otra vez ninguno. La primera cifra era cierta y decía poco: medía qué tan bien había arreglado esos dos proyectos.

El segundo y el tercero nunca aparecieron en pruebas pequeñas. Aparecieron al escanear proyectos reales antes y después de cada cambio y leer las diferencias.

## Lo que dicen las cifras y lo que no

Cada hallazgo en DVWA se leyó a mano, y Psalm y Semgrep CE se calificaron contra la misma lista de 65 ubicaciones vulnerables. La primera fila se midió de nuevo con la versión 1.0.0 y no ha cambiado desde la 0.5.0:

| Herramienta | Encontradas | Falsos positivos | Precisión | Recall |
|---|---|---|---|---|
| sink-php 1.0.0 | 62 | 11 | 84,9 % | 95,4 % |
| Psalm 7.44.0 | 25 | 22 | 53,2 % | 38,5 % |
| Semgrep CE 1.190.0 | 20 | 8 | 71,4 % | 30,8 % |

Hay que leerlas con cuidado:

- DVWA es la aplicación contra la que `sink-php` se fue mejorando, versión tras versión. La primera ejecución encontró 16 de las 25 debilidades intencionales; esta encuentra 22. Las otras dos herramientas corrieron con su configuración por defecto y no tuvieron esa oportunidad.
- Tres de las ubicaciones las encontró Psalm primero. El modelo que las cubre se escribió después de verlo.
- DVWA es PHP de estilo antiguo, sin framework ni autoloader, y eso perjudica a Psalm más que un proyecto moderno.

Otras dos comprobaciones. La herramienta reporta el flujo del aviso en 8 de 8 vulnerabilidades publicadas, sobre las versiones reales de siete proyectos PHP, y deja de reportarlo en 5 de las 8 versiones corregidas. En el framework Laravel, 3222 archivos sin fallas intencionales, no reporta nada.

### En aplicaciones grandes es sobre todo ruido

DVWA es pequeña. Para ver qué obtiene alguien con una aplicación grande, tomé muestras al azar de 60 hallazgos y leí cada uno en el código:

| Muestra | Proyectos | Versión | Fallas reales |
|---|---|---|---|
| 1 | TorrentPier, Admidio | 0.5.0 | 0 de 60 |
| 2 | los mismos | camino a la 0.6.0 | 3 de 60 |
| 3 | los mismos | camino a la 0.7.0 | 11 de 60 |
| 4 | FreshRSS, Piwigo, nunca vistos antes | camino a la 0.8.0 | 0 de 60 |
| 5 | Cacti, osTicket, nunca vistos antes | camino a la 0.8.0 | 0 de 60 |

La mayoría de los falsos positivos viene de unas pocas simplificaciones, y cada una explica muchos hallazgos. En la primera muestra fue una sola: un método veía el objeto sobre el que corre como un único valor, así que lo que guardaba una propiedad salía por otra. En Cacti fue la sesión: una clave que la herramienta no lograba averiguar se tomaba por cualquier clave, así que lo que guardaba una página salía por el nombre de usuario.

Corregir causas como estas llevó a TorrentPier de 1459 hallazgos a 36 y a Admidio de 721 a 56 entre la 0.5.0 y la 1.0.0. Pero cada proyecto nuevo trae causas propias. La versión 1.0.0 no se ha muestreado, así que no doy una precisión para ella. En una aplicación grande hay que esperar que la mayoría de sus hallazgos sean falsos, y usarla para revisar lo que añade un cambio más que para auditarlo todo de una vez. [Las causas, corregidas y abiertas](evaluation.md#large-real-projects), están listadas (en inglés).

[evaluation.md](evaluation.md) (en inglés) tiene cada veredicto, y `bench/run.sh` reproduce la comparación.

## Lo que todavía no ve

- **XSS de DOM**, las tres debilidades que le faltan en DVWA. Están en JavaScript.
- **Constructores de consultas y ORM.** Solo se leen las consultas cuyo texto está en el código.
- **Alias.** Las referencias (`&$x`) no se siguen.
- **Código dinámico.** `eval`, `$$name` y las llamadas a través de una variable se aproximan.
- **Fallas que no son de flujo de datos**: falta de autorización, criptografía débil, condiciones de carrera.

La versión 1.0 es una promesa sobre la interfaz y no sobre nada de esto: los comandos, los archivos de reglas y el reporte SARIF [se mantienen compatibles hasta la 2.0](compatibility.md) (en inglés). Lo que encuentra va a seguir cambiando.

Un escaneo limpio significa que no se encontró ningún flujo de los siete tipos que conoce. No significa que la aplicación sea segura.

## Pruébalo

```console
$ go install github.com/santyxswc/sink-php/cmd/sink-php@v1.0.0
$ sink-php scan ruta/al/proyecto
```

Los dos archivos del inicio están en [docs/demo/shop](demo/shop).
