# Seguir un valor a través de una aplicación PHP

[English](writeup.md) | **Español**

Por Santiago Caicedo, diciembre de 2026. Escrito para sink-php 0.7.0; la tabla comparativa se midió con la 0.5.0 y es la misma con la 0.6.0.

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

Para la sesión, una escritura en `$_SESSION['id']` en cualquier archivo se guarda bajo esa clave, y una lectura de la clave en cualquier otro archivo la recupera.

Para la base de datos, el análisis lee el texto de las consultas. Un `INSERT` o un `UPDATE` guarda los hechos que escribe por tabla y columna; un `SELECT` devuelve lo que contienen sus columnas. El escape de SQL se deshace al guardar, porque la base de datos almacena el texto original.

Es una aproximación. No sabe qué petición llegó primero ni si la fila se borró. Supone que lo que se puede guardar se puede leer, que es la suposición útil cuando se buscan fallas. No lee constructores de consultas ni ORM, y sigue una sentencia preparada solo dentro de una función.

## Tres errores

**Un hallazgo correcto con la traza equivocada.** Un hallazgo de DVWA se marcó primero como falso positivo porque su traza pasaba por `htmlspecialchars`. La falla era real. Dos caminos llegaban a la misma línea, uno escapado y otro no, y al unirse el análisis conservaba la explicación del que no era. Una traza que no se sostiene hace que se descarte una falla real, así que era tan grave como no encontrarla.

**Una idea precisa aplicada con demasiada amplitud.** Una base de datos cita en su error la parte de la consulta que falló, así que imprimir `$e->getMessage()` puede devolver la petición a la página. La primera versión marcaba toda la excepción como contaminada. Encontró los tres casos de DVWA y añadió 550 hallazgos en Admidio, cuya clase de base de datos captura todas las consultas y pasa la excepción a otras partes. Ahora solo se contamina el mensaje, en la función que captura: los tres casos siguen y los 550 desaparecieron.

**Un límite que servía hasta que dejó de servir.** Los arreglos se siguen clave por clave hasta un número fijo de claves, y después se tratan como un solo valor. En un arreglo local casi nunca importa. En la sesión de una aplicación grande significaba que una clave contaminada las contaminaba todas. La sesión necesitó su propio almacén sin ese límite.

Los dos últimos nunca aparecieron en pruebas pequeñas. Aparecieron al escanear proyectos reales antes y después de cada cambio y leer las diferencias.

## Lo que dicen las cifras y lo que no

Cada hallazgo en DVWA se leyó a mano, y Psalm y Semgrep CE se calificaron contra la misma lista de 65 ubicaciones vulnerables:

| Herramienta | Encontradas | Falsos positivos | Precisión | Recall |
|---|---|---|---|---|
| sink-php 0.5.0 | 62 | 11 | 84,9 % | 95,4 % |
| Psalm 7.44.0 | 25 | 22 | 53,2 % | 38,5 % |
| Semgrep CE 1.190.0 | 20 | 8 | 71,4 % | 30,8 % |

Hay que leerlas con cuidado:

- DVWA es la aplicación contra la que `sink-php` se fue mejorando, versión tras versión. La primera ejecución encontró 16 de las 25 debilidades intencionales; esta encuentra 22. Las otras dos herramientas corrieron con su configuración por defecto y no tuvieron esa oportunidad.
- Tres de las ubicaciones las encontró Psalm primero. El modelo que las cubre se escribió después de verlo.
- DVWA es PHP de estilo antiguo, sin framework ni autoloader, y eso perjudica a Psalm más que un proyecto moderno.
- En proyectos reales grandes el resultado es mucho peor. En una muestra al azar de 60 hallazgos de la versión 0.5.0 en TorrentPier y Admidio, leída a mano, ninguno era real. La mayoría venía de una sola simplificación: un método veía el objeto sobre el que corre como un único valor, así que lo que guardaba una propiedad salía por otra. Corregir eso y otras tres causas menores llevó a TorrentPier de 1459 hallazgos a 135 y a Admidio de 721 a 234 en la versión 0.6.0. Una segunda muestra, tomada a mitad de camino, tuvo 3 fallas reales en 60. Después, seguir cada campo a través de las llamadas y usar los tipos declarados dejó los proyectos en 76 y 113 hallazgos; una tercera muestra, tomada en el camino, tuvo 11 reales en 60. Es un avance y sigue siendo sobre todo ruido; [las causas abiertas](evaluation.md#large-real-projects) están listadas.

El framework Laravel es la comprobación en sentido contrario: 3217 archivos de código sin fallas intencionales, y 0 hallazgos.

[evaluation.md](evaluation.md) (en inglés) tiene cada veredicto, y `bench/run.sh` reproduce la comparación.

## Lo que todavía no ve

- **XSS de DOM**, las tres debilidades que le faltan en DVWA. Están en JavaScript.
- **Alias.** Las referencias (`&$x`) no se siguen.
- **Código dinámico.** `eval`, `$$name` y las llamadas a través de una variable se aproximan.
- **Fallas que no son de flujo de datos**: falta de autorización, criptografía débil, condiciones de carrera.

Un escaneo limpio significa que no se encontró ningún flujo de los siete tipos que conoce. No significa que la aplicación sea segura.

## Pruébalo

```console
$ go install github.com/santyxswc/sink-php/cmd/sink-php@v0.7.0
$ sink-php scan ruta/al/proyecto
```

Los dos archivos del inicio están en [docs/demo/shop](demo/shop).
