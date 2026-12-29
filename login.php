<?php
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Methods: POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type");
header("Content-Type: application/json");

// Handle preflight (CORS)
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $conn = mysqli_connect("localhost", "hmftj_interns", "Pakistan@786", "hmftj_interns");

    if (!$conn) {
        die(json_encode(["error" => "Connection failed: " . mysqli_connect_error()]));
    }

    // Read JSON input
    $input = json_decode(file_get_contents('php://input'), true);
    $email = filter_var($input['email'], FILTER_SANITIZE_EMAIL);
    $password = $input['password'];

    // Use your actual primary key column (e.g., user_id)
    $stmt = $conn->prepare("SELECT user_id, name, password FROM Uusers WHERE email = ?");
    $stmt->bind_param("s", $email);

    $stmt->execute();
    $stmt->store_result();
    $stmt->bind_result($user_id, $name, $hashedPassword);

    if ($stmt->num_rows > 0) {
        $stmt->fetch();
        if (password_verify($password, $hashedPassword)) {
            echo json_encode([
                "message" => "Login successful!",
                "user_id" => $user_id,
                "name" => $name
            ]);
        } else {
            echo json_encode(["error" => "Invalid credentials!"]);
        }
    } else {
        echo json_encode(["error" => "User not found!"]);
    }

    $stmt->close();
    $conn->close();
}
?>