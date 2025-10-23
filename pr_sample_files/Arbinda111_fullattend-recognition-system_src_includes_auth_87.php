<?php
if (!defined('APP_PATH')) {
    define('APP_PATH', dirname(__DIR__, 2));
}

require_once APP_PATH . '/config/config.php';
require_once APP_PATH . '/src/utils/SecurityHelper.php';

/**
 * Authentication middleware
 * Handles user authentication, authorization, and security
 */

// Initialize secure session
SecurityHelper::initializeSecureSession();

// Set security headers
SecurityHelper::setSecurityHeaders();

// Validate origin for CSRF protection
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !SecurityHelper::validateOrigin()) {
    SecurityHelper::logSecurityEvent('invalid_origin', [
        'origin' => $_SERVER['HTTP_ORIGIN'] ?? 'none',
        'referer' => $_SERVER['HTTP_REFERER'] ?? 'none'
    ]);
    http_response_code(403);
    die('Invalid request origin');
}

/**
 * Enhanced user authentication check
 */
function requireAuth(): void
{
    if (!isLoggedIn()) {
        // Log failed access attempt
        SecurityHelper::logSecurityEvent('unauthorized_access', [
            'url' => $_SERVER['REQUEST_URI'] ?? '',
            'method' => $_SERVER['REQUEST_METHOD'] ?? ''
        ]);
        
        header('Location: /login.php?redirect=' . urlencode($_SERVER['REQUEST_URI'] ?? ''));
        exit;
    }
    
    // Check session validity
    if (!validateSession()) {
        session_unset();
        session_destroy();
        header('Location: /login.php?session_expired=1');
        exit;
    }
}

/**
 * Require specific role
 */
function requireRole(string $role): void
{
    requireAuth();
    
    if (!hasRole($role)) {
        SecurityHelper::logSecurityEvent('insufficient_privileges', [
            'required_role' => $role,
            'user_role' => $_SESSION['user_role'] ?? 'none',
            'url' => $_SERVER['REQUEST_URI'] ?? ''
        ]);
        
        http_response_code(403);
        header('Location: /dashboard.php?error=insufficient_privileges');
        exit;
    }
}

/**
 * Check if user is logged in
 */
function isLoggedIn(): bool
{
    return isset($_SESSION['user_id']) && 
           isset($_SESSION['user_role']) && 
           isset($_SESSION['login_time']) &&
           validateSession();
}

/**
 * Check if user has specific role
 */
function hasRole(string $role): bool
{
    return isLoggedIn() && $_SESSION['user_role'] === $role;
}

/**
 * Validate current session
 */
function validateSession(): bool
{
    // Check session timeout
    if (isset($_SESSION['last_activity'])) {
        if (time() - $_SESSION['last_activity'] > SESSION_TIMEOUT) {
            return false;
        }
    }
    
    // Update last activity
    $_SESSION['last_activity'] = time();
    
    // Check if session data is consistent
    if (!isset($_SESSION['user_id']) || !isset($_SESSION['user_role'])) {
        return false;
    }
    
    // Validate user still exists and is active (optional database check)
    if (function_exists('validateUserSession')) {
        return validateUserSession($_SESSION['user_id']);
    }
    
    return true;
}

/**
 * Login user with security checks
 */
function loginUser(array $userData): bool
{
    // Rate limiting check
    $identifier = 'login_' . ($userData['email'] ?? 'unknown');
    if (!SecurityHelper::rateLimit($identifier, 5, 300)) {
        SecurityHelper::logSecurityEvent('login_rate_limit_exceeded', [
            'email' => $userData['email'] ?? 'unknown'
        ]);
        return false;
    }
    
    // Regenerate session ID to prevent session fixation
    session_regenerate_id(true);
    
    // Set session data
    $_SESSION['user_id'] = $userData['id'];
    $_SESSION['user_role'] = $userData['role'];
    $_SESSION['user_email'] = $userData['email'];
    $_SESSION['login_time'] = time();
    $_SESSION['last_activity'] = time();
    $_SESSION['ip_address'] = SecurityHelper::getClientIP();
    
    // Store user data for easy access
    $_SESSION['user'] = [
        'id' => $userData['id'],
        'email' => $userData['email'],
        'role' => $userData['role'],
        'first_name' => $userData['first_name'] ?? '',
        'last_name' => $userData['last_name'] ?? '',
        'student_id' => $userData['student_id'] ?? null
    ];
    
    // Log successful login
    SecurityHelper::logSecurityEvent('user_login', [
        'user_id' => $userData['id'],
        'email' => $userData['email'],
        'role' => $userData['role']
    ]);
    
    return true;
}

/**
 * Logout user
 */
function logoutUser(): void
{
    if (isLoggedIn()) {
        SecurityHelper::logSecurityEvent('user_logout', [
            'user_id' => $_SESSION['user_id'],
            'session_duration' => time() - ($_SESSION['login_time'] ?? time())
        ]);
    }
    
    // Clear all session data
    $_SESSION = [];
    
    // Delete session cookie
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000,
            $params["path"], $params["domain"],
            $params["secure"], $params["httponly"]
        );
    }
    
    // Destroy session
    session_destroy();
}

/**
 * Generate and validate CSRF tokens for forms
 */
function csrf_token(string $action = 'default'): string
{
    return SecurityHelper::generateCSRFToken($action);
}

function csrf_field(string $action = 'default'): string
{
    $token = csrf_token($action);
    return '<input type="hidden" name="' . CSRF_TOKEN_NAME . '" value="' . $token . '">';
}

function verify_csrf_token(string $action = 'default'): bool
{
    $token = $_POST[CSRF_TOKEN_NAME] ?? $_GET[CSRF_TOKEN_NAME] ?? '';
    
    if (empty($token)) {
        SecurityHelper::logSecurityEvent('csrf_token_missing', [
            'action' => $action,
            'url' => $_SERVER['REQUEST_URI'] ?? ''
        ]);
        return false;
    }
    
    $isValid = SecurityHelper::verifyCSRFToken($token, $action);
    
    if (!$isValid) {
        SecurityHelper::logSecurityEvent('csrf_token_invalid', [
            'action' => $action,
            'url' => $_SERVER['REQUEST_URI'] ?? ''
        ]);
    }
    
    return $isValid;
}

/**
 * Secure output functions
 */
function h($value): string
{
    if (is_array($value)) {
        return json_encode($value, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP);
    }
    
    return SecurityHelper::sanitizeOutput((string)$value);
}

function h_allow_html($value): string
{
    return SecurityHelper::sanitizeOutput((string)$value, true);
}

/**
 * Input sanitization
 */
function sanitize_input($value, string $type = 'string')
{
    if (is_array($value)) {
        return array_map(function($item) use ($type) {
            return sanitize_input($item, $type);
        }, $value);
    }
    
    return SecurityHelper::sanitizeInput((string)$value, $type);
}

/**
 * File upload validation
 */
function validate_file_upload(array $file, array $allowedTypes, int $maxSize): array
{
    return SecurityHelper::validateFileUpload($file, $allowedTypes, $maxSize);
}

/**
 * Password validation
 */
function validate_password_strength(string $password): array
{
    return SecurityHelper::validatePasswordStrength($password);
}

/**
 * Generate secure filename
 */
function generate_secure_filename(string $originalName): string
{
    $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    $filename = SecurityHelper::generateSecureToken(16);
    return $filename . '.' . $extension;
}

/**
 * Check if current request method matches expected
 */
function require_method(string $method): void
{
    if ($_SERVER['REQUEST_METHOD'] !== strtoupper($method)) {
        http_response_code(405);
        header('Allow: ' . strtoupper($method));
        die('Method not allowed');
    }
}

/**
 * Verify CSRF token for POST requests
 */
function require_csrf(string $action = 'default'): void
{
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (!verify_csrf_token($action)) {
            http_response_code(403);
            die('CSRF token validation failed');
        }
    }
}

/**
 * Enhanced redirect function with security checks
 */
function secure_redirect(string $url, int $statusCode = 302): void
{
    // Validate URL to prevent open redirects
    if (!preg_match('/^\/[a-zA-Z0-9\/_\-\?&=]*$/', $url)) {
        // If not a relative URL, check if it's our domain
        $parsedUrl = parse_url($url);
        $allowedHosts = [
            parse_url(APP_URL, PHP_URL_HOST),
            'localhost',
            '127.0.0.1'
        ];
        
        if (!isset($parsedUrl['host']) || !in_array($parsedUrl['host'], $allowedHosts)) {
            SecurityHelper::logSecurityEvent('open_redirect_attempt', [
                'attempted_url' => $url
            ]);
            $url = '/dashboard.php'; // Safe fallback
        }
    }
    
    header('Location: ' . $url, true, $statusCode);
    exit;
}

/**
 * Rate limiting for specific actions
 */
function check_rate_limit(string $action, int $maxAttempts = 10, int $timeWindow = 300): bool
{
    $identifier = $action . '_' . SecurityHelper::getClientIP();
    return SecurityHelper::rateLimit($identifier, $maxAttempts, $timeWindow);
}

/**
 * Validate database user session (called from validateSession if function exists)
 */
function validateUserSession(int $userId): bool
{
    global $pdo;
    
    try {
        $stmt = $pdo->prepare("SELECT status FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([$userId]);
        $user = $stmt->fetch();
        
        return $user && $user['status'] === 'active';
    } catch (PDOException $e) {
        SecurityHelper::logSecurityEvent('session_validation_error', [
            'user_id' => $userId,
            'error' => $e->getMessage()
        ]);
        return false;
    }
}

/**
 * Clean up security resources periodically
 */
function cleanup_security_resources(): void
{
    SecurityHelper::cleanup();
    
    // Clean old log files (keep last 30 days)
    $logFile = APP_PATH . '/logs/security.log';
    if (file_exists($logFile) && filemtime($logFile) < strtotime('-30 days')) {
        $archiveFile = APP_PATH . '/logs/security_' . date('Y-m-d', filemtime($logFile)) . '.log';
        rename($logFile, $archiveFile);
    }
}

// Perform cleanup on random requests (1% chance)
if (mt_rand(1, 100) === 1) {
    cleanup_security_resources();
}

// Additional security checks for admin area
if (strpos($_SERVER['REQUEST_URI'] ?? '', '/admin') === 0) {
    requireRole('admin');
    
    // Additional logging for admin actions
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        SecurityHelper::logSecurityEvent('admin_action', [
            'url' => $_SERVER['REQUEST_URI'] ?? '',
            'post_data' => array_keys($_POST),
            'user_id' => $_SESSION['user_id'] ?? null
        ]);
    }
}
?>