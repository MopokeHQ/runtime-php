<?php

// A stand-in for MopokeHQ, run with php -S by tests/run.php. It records each
// request to the file named by MOPOKE_TEST_RECORD and answers like the API.
$record = getenv('MOPOKE_TEST_RECORD');
$body = file_get_contents('php://input');
file_put_contents($record, json_encode([
    'method' => $_SERVER['REQUEST_METHOD'],
    'path' => parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH),
    'authorization' => isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : '',
    'content_type' => isset($_SERVER['CONTENT_TYPE']) ? $_SERVER['CONTENT_TYPE'] : '',
    'body' => json_decode($body, true),
]));
header('Content-Type: application/json');
if ($_SERVER['HTTP_AUTHORIZATION'] !== 'Bearer mpk_good') {
    http_response_code(401);
    echo json_encode(['error' => 'invalid_token', 'message' => 'That token is unknown or was revoked.']);
    return;
}
http_response_code(201);
echo json_encode(['component_id' => 'c1', 'environment' => 'production']);
