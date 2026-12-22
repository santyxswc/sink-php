<?php
$db = new mysqli('localhost', 'app', 'secret', 'shop');
$rows = $db->query("SELECT name FROM members");
while ($row = $rows->fetch_assoc()) {
    echo "<li>" . $row['name'] . "</li>";
}
