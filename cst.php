<?php

/**
 * Plugin Name: Pretty Search URLs (MU)
 * Description: Enables pretty search URLs like /search/parameter and redirects old search query URLs.
 * Version: 1.0
 * Author: Kian babaabady
 * Author URI: kianbabaabady.ir
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * GitHub Plugin URI: your-github-repo-link (e.g., https://github.com/kianbabaabady/pretty-search-urls)
 */
if (! defined('ABSPATH')) {
    exit; // Exit if accessed directly.
}

/**
 * Detects common malicious URL patterns to prevent various web attacks.
 *
 * This function scrutinizes the input string for signatures of:
 * - **Directory Traversal**: Attempts to access unauthorized files/directories (e.g., ../, /etc/passwd).
 * - **Local/Remote File Inclusion (LFI/RFI)**: Tries to include malicious files (e.g., php://filter, http://).
 * - **SQL Injection (SQLi)**: Attempts to manipulate database queries (e.g., quotes, SQL keywords, comments).
 * - **Cross-Site Scripting (XSS)**: Tries to inject malicious client-side scripts (e.g., <script>, javascript:).
 * - **Command Injection**: Attempts to execute OS commands on the server (e.g., ;, |, `).
 *
 * It decodes URL encoding to catch obfuscated attempts and checks for null bytes.
 *
 * @param string $input The string (typically a search query) to scan for malicious patterns.
 * @return bool True if a malicious pattern is detected, false otherwise.
 */
function my_detect_malicious_url_parameters($input)
{
    // Decode URL encoding to reveal obfuscated attack patterns.
    $decoded_input = urldecode($input);

    // Patterns for Directory Traversal and File Inclusion (LFI/RFI).
    $file_inclusion_patterns = array(
        '../',
        '%2e%2e%2f', // Traversal (encoded & decoded)
        '..\\',
        '%2e%2e%5c', // Windows traversal (encoded & decoded)
        './',
        '.\\', // Relative paths
        '%252e%252e%252f',
        '%252e%252e%255c', // Double-encoded traversal
        '/proc/',
        '/etc/',
        '/var/www/',
        '/home/', // Sensitive directories
        'php://filter',
        'data://',
        'file://', // PHP stream wrappers
        'http://',
        'https://', // Remote file inclusion indicators
        '\\\\',
        '//', // Double slashes for path manipulation
    );

    foreach ($file_inclusion_patterns as $pattern) {
        if (stripos($decoded_input, $pattern) !== false) {
            return true;
        }
    }

    // Check for null bytes, often used to truncate strings or bypass filters.
    if (strpos($input, "\0") !== false || strpos($input, '%00') !== false) {
        return true;
    }

    // Patterns for SQL Injection (SQLi) attacks.
    $sqli_patterns = array(
        "'",
        '"', // Quotes for breaking out of string literals
        '--',
        '#',
        '/*',
        '*/', // SQL comments
        'OR ',
        'AND ',
        'SELECT ',
        'UNION ', // Common SQL keywords
        'CAST(',
        'CONCAT(',
        'INFORMATION_SCHEMA',
        'LIMIT ', // Advanced SQLi keywords/functions
        'ORDER BY ',
        'SLEEP(',
        'BENCHMARK(',
        'WAITFOR DELAY', // Time-based SQLi
        'XPATH(',
        'FLOOR(',
        'COUNT(*)', // Error-based SQLi
        'NULL',
        'FROM ',
        'WHERE ',
        'HAVING ', // SQL clauses
        'DROP ',
        'ALTER ',
        'CREATE ',
        'INSERT ',
        'UPDATE ',
        'DELETE ', // DDL/DML commands
        'EXISTS(',
        'SQL_INJECTION', // Other common indicators
    );

    foreach ($sqli_patterns as $pattern) {
        if (stripos($decoded_input, $pattern) !== false) {
            return true;
        }
    }

    // Patterns for Cross-Site Scripting (XSS) attacks.
    $xss_patterns = array(
        '<script',
        '</script>',
        'javascript:',
        '&#x', // Script tags and protocols
        'alert(',
        'confirm(',
        'prompt(', // Common JavaScript functions
        'onload=',
        'onerror=',
        'onmouseover=', // Event handlers
        'expression(',
        'document.cookie',
        'window.location', // Advanced XSS techniques
        'eval(',
        'setTimeout(',
        'innerHTML', // JavaScript execution
        'src=',
        'href=',
        'data:',
        'vbscript:', // Attribute-based XSS
        '<img>',
        '<svg',
        '<body',
        '<iframe',
        '<object',
        '<embed',
        '<link', // HTML tags for XSS
    );

    foreach ($xss_patterns as $pattern) {
        if (stripos($decoded_input, $pattern) !== false) {
            return true;
        }
    }

    // Patterns for Command Injection (OS Command Injection) attacks.
    $command_injection_patterns = array(
        '&',
        '|',
        ';',
        '&&',
        '||', // Command chaining/piping
        '`',
        '$(', // Command substitution
        'nc ',
        'wget ',
        'curl ', // Network/download utilities
        'bash',
        'sh',
        'cmd.exe',
        'powershell', // Shells
        'python ',
        'perl ',
        'ruby ', // Scripting languages
        'cat ',
        'type ',
        'ls ',
        'dir ',
        'id ',
        'whoami',
        'uname', // OS commands for info/access
        'ping ',
        'sleep ', // Used in blind injection
    );

    foreach ($command_injection_patterns as $pattern) {
        if (stripos($decoded_input, $pattern) !== false) {
            return true;
        }
    }

    return false; // No malicious pattern detected.
}

/**
 * Handles all search queries: blocks malicious attempts and redirects valid ones.
 *
 * This function hooks into the 'template_redirect' action. It first
 * performs a universal check for malicious patterns in any search query.
 * If a malicious pattern is detected, it serves a 403 Forbidden page.
 * Otherwise, for valid search queries, it redirects to a clean `/search/search_term`
 * URL format, ensuring a smooth user experience and preventing redirect loops.
 */
function my_custom_search_handler()
{
    // Only proceed if it's a search page and a search term is present.
    if (is_search() && ! empty(get_query_var('s'))) {

        $search_term = get_query_var('s');

        // Block malicious requests immediately.
        if (my_detect_malicious_url_parameters($search_term)) {
            wp_die(
                '<h1>Forbidden Access</h1><p>Your request contains potentially malicious parameters and has been blocked.</p>',
                'Forbidden',
                array('response' => 403)
            );
            exit; // Stop further script execution.
        }

        // For non-malicious queries, redirect to the pretty URL format
        // if the current URL isn't already in that format.
        if (strpos($_SERVER['REQUEST_URI'], '/search/') === false) {
            $safe_search_term = str_replace(array('/', '.', '\\'), '', $search_term);
            // sanitize_text_field is already applied by get_query_var('s')
            $url_safe_term = urlencode($safe_search_term);
            $redirect_url = home_url('/search/' . $url_safe_term);

            wp_redirect($redirect_url, 301);
            exit; // Ensure immediate redirect.
        }
    }
}
add_action('template_redirect', 'my_custom_search_handler');

/**
 * Adds a rewrite rule to enable the custom `/search/search_term` URL structure.
 *
 * This function ensures WordPress recognizes the new URL format and maps it
 * to the standard search query variable.
 *
 * @param array $rules Existing WordPress rewrite rules.
 * @return array Modified rewrite rules.
 */
function my_custom_search_rewrite_rules($rules)
{
    $new_rules = array(
        'search/(.+)/?$' => 'index.php?s=' . '$matches[1]'
    );
    return $new_rules + $rules;
}
add_filter('rewrite_rules_array', 'my_custom_search_rewrite_rules');

// IMPORTANT: Rewrite rules need to be flushed manually after plugin installation or updates.
// Visit WordPress Dashboard > Settings > Permalinks and click 'Save Changes'.
