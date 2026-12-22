<?php
$db = new mysqli('localhost', 'app', 'secret', 'shop');
$name = $db->real_escape_string($_POST['name']);
$db->query("INSERT INTO members (name) VALUES ('$name')");
