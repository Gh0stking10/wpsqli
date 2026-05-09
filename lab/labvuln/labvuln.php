<?php
/*
Plugin Name: Lab Vuln SQLi
Plugin URI:  https://localhost/labvuln
Description: DELIBERATELY VULNERABLE plugin for wpsqli end-to-end demo. DO NOT use anywhere except an isolated lab.
Version:     0.1.0
Author:      eni-lab
License:     MIT
*/

if ( ! defined( 'ABSPATH' ) ) { exit; }

/* =========================================================================
 *  ANTI-PATTERN #1 — public AJAX endpoint that concatenates a GET param
 *  straight into a $wpdb->get_results() call.
 *
 *  Reachable unauthenticated at:
 *      /wp-admin/admin-ajax.php?action=labvuln_lookup&id=1
 *
 *  Vulnerable to:
 *      - UNION-based SQLi (rows are JSON-reflected)
 *      - BOOLEAN-based   (row count → response size delta)
 *      - ERROR-based     (last_error is included in the JSON envelope)
 *      - TIME-based      (SLEEP/BENCHMARK in the WHERE)
 * ========================================================================= */
add_action( 'wp_ajax_nopriv_labvuln_lookup', 'labvuln_lookup' );
add_action( 'wp_ajax_labvuln_lookup',         'labvuln_lookup' );

function labvuln_lookup() {
    global $wpdb;

    // VULN: no sanitisation, no $wpdb->prepare(), no esc_sql().
    $id = isset( $_GET['id'] ) ? $_GET['id'] : '1';

    $sql = "SELECT ID, post_title, post_status FROM {$wpdb->posts} WHERE ID = $id";

    $rows = $wpdb->get_results( $sql, ARRAY_A );

    header( 'Content-Type: application/json' );
    echo wp_json_encode( array(
        // SQL echoed for lab transparency only:
        'sql'        => $sql,
        'rows'       => $rows,
        // Echoing last_error makes ERROR-based payloads visible end-to-end:
        'last_error' => $wpdb->last_error,
    ) );
    wp_die();
}

/* =========================================================================
 *  ANTI-PATTERN #2 — REST route concatenating `orderby` directly into ORDER BY.
 *  Reachable unauthenticated at:
 *      /wp-json/labvuln/v1/list?orderby=ID
 *
 *  ORDER BY injection is one of the trickiest classes — UNION won't help
 *  but stacked ORDER BY (ID), (extractvalue(...)) lands cleanly.
 * ========================================================================= */
add_action( 'rest_api_init', function () {
    register_rest_route( 'labvuln/v1', '/list', array(
        'methods'             => 'GET',
        'callback'            => 'labvuln_rest_list',
        'permission_callback' => '__return_true',
    ) );
} );

function labvuln_rest_list( $req ) {
    global $wpdb;
    $orderby = $req->get_param( 'orderby' ) ?: 'ID';

    // VULN: ORDER BY concatenation.
    $sql = "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status='publish' ORDER BY $orderby LIMIT 5";

    $rows = $wpdb->get_results( $sql, ARRAY_A );
    return array(
        'sql'        => $sql,
        'rows'       => $rows,
        'last_error' => $wpdb->last_error,
    );
}
