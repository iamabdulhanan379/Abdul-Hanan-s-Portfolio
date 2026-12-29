<?php
// Enable error reporting for debugging (remove in production)
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);
error_reporting(E_ALL);

header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Methods: POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type");
header("Content-Type: application/json");

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $conn = mysqli_connect("localhost", "hmftj_interns", "Pakistan@786", "hmftj_interns");

    if (!$conn) {
        echo json_encode(["error" => "Connection failed: " . mysqli_connect_error()]);
        http_response_code(500);
        exit();
    }

    // Read JSON input
    $input = json_decode(file_get_contents('php://input'), true);

    // Validate input
    if (
        !$input ||
        !isset($input['email']) || !isset($input['password']) ||
        empty($input['email']) || empty($input['password'])
    ) {
        echo json_encode(["error" => "Missing or empty email or password"]);
        http_response_code(400);
        $conn->close();
        exit();
    }

    $email = filter_var($input['email'], FILTER_SANITIZE_EMAIL);
    $password = password_hash($input['password'], PASSWORD_DEFAULT);

    // Check if email already exists
    $checkStmt = $conn->prepare("SELECT user_id FROM Uusers WHERE email = ?");
    if (!$checkStmt) {
        echo json_encode(["error" => "Prepare failed: " . $conn->error]);
        http_response_code(500);
        $conn->close();
        exit();
    }
    $checkStmt->bind_param("s", $email);
    $checkStmt->execute();
    $checkStmt->store_result();

    if ($checkStmt->num_rows > 0) {
        echo json_encode(["error" => "Email already registered."]);
        $checkStmt->close();
        $conn->close();
        exit();
    }
    $checkStmt->close();

    // Proceed with signup
    $stmt = $conn->prepare("INSERT INTO Uusers (email, password) VALUES (?, ?)");
    if (!$stmt) {
        echo json_encode(["error" => "Prepare failed: " . $conn->error]);
        http_response_code(500);
        $conn->close();
        exit();
    }
    $stmt->bind_param("ss", $email, $password);

    if ($stmt->execute()) {
        echo json_encode(["message" => "Signup successful!"]);
    } else {
        echo json_encode(["error" => "Error: " . $stmt->error]);
        http_response_code(500);
    }

    $stmt->close();
    $conn->close();
}
?>