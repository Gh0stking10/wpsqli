# lab/ — deliberately vulnerable WordPress plugin

> ⚠️ **DO NOT install this plugin on any WordPress site reachable from the internet, a corporate network, or a host you share with anyone else.** It exists only to give `wpsqli` a known-vulnerable target to exercise against. Treat it like a loaded weapon.

## What's in here

```
lab/
└── labvuln/
    └── labvuln.php      ← the deliberately-vulnerable plugin (one file)
```

`labvuln` ships **two intentional anti-patterns**, each exposed unauthenticated. Both classes are a regular feature of real plugin/theme audits — the plugin is structured so each one maps cleanly to a wpsqli technique.

## Anti-pattern #1 — AJAX endpoint with raw GET concatenation

```php
add_action( 'wp_ajax_nopriv_labvuln_lookup', 'labvuln_lookup' );

function labvuln_lookup() {
    global $wpdb;
    $id  = isset( $_GET['id'] ) ? $_GET['id'] : '1';            // ← VULN: no sanitisation
    $sql = "SELECT ID, post_title, post_status FROM {$wpdb->posts} WHERE ID = $id";
    $rows = $wpdb->get_results( $sql, ARRAY_A );
    echo wp_json_encode([
        'sql'        => $sql,                  // echoed for lab transparency
        'rows'       => $rows,                 // → UNION reflection
        'last_error' => $wpdb->last_error,     // → ERROR-based reflection
    ]);
}
```

| Reachable at | Context | Reflects via | Hits with |
|---|---|---|---|
| `/wp-admin/admin-ajax.php?action=labvuln_lookup&id=1` | integer (no quoting around `$id`) | `rows` (JSON), `last_error` | UNION, ERROR, BOOLEAN, TIME |

A note on context: because WordPress applies `wp_magic_quotes()` to all GET/POST/COOKIE input, single-quote payloads get backslash-escaped before they reach the SQL string. The labvuln endpoint is therefore **integer-context only** in practice — payloads must look like `0 UNION SELECT …`, not `' UNION SELECT …`. This is a real-world constraint that the patched `wpsqli` exploiter handles automatically (it probes both contexts and locks in the one that lands).

## Anti-pattern #2 — REST route with raw `ORDER BY` concatenation

```php
register_rest_route( 'labvuln/v1', '/list', [
    'methods'             => 'GET',
    'callback'            => 'labvuln_rest_list',
    'permission_callback' => '__return_true',
] );

function labvuln_rest_list( $req ) {
    global $wpdb;
    $orderby = $req->get_param( 'orderby' ) ?: 'ID';
    // ← VULN: ORDER BY concatenation
    $sql = "SELECT ID, post_title FROM {$wpdb->posts}
              WHERE post_status='publish' ORDER BY $orderby LIMIT 5";
    return [ 'sql' => $sql, 'rows' => $wpdb->get_results( $sql, ARRAY_A ),
             'last_error' => $wpdb->last_error ];
}
```

| Reachable at | Context | Hits with |
|---|---|---|
| `/wp-json/labvuln/v1/list?orderby=ID` | `ORDER BY` clause | ERROR-based subqueries (`extractvalue`, `updatexml`); UNION does **not** apply here |

`ORDER BY` injection is one of the more interesting classes — UNION won't help (you can't add columns to an `ORDER BY` rhs), but expressions like `(SELECT IF(…, SLEEP(5), 0))` or `extractvalue(1, concat(0x7e, (SELECT user_pass FROM wp_users LIMIT 1)))` evaluate per-row and exfil cleanly.

## Setup — installing the plugin into a lab WordPress

Assumes you have a working local WordPress (any version 6.x; for the WP 6.8+ hash format demo to be relevant, use 6.8 or newer).

### 1. Drop the file in place

```bash
cp lab/labvuln/labvuln.php   /path/to/wordpress/wp-content/plugins/labvuln/labvuln.php
mkdir -p                       /path/to/wordpress/wp-content/plugins/labvuln
# (re-copy if mkdir was needed)
```

### 2. Activate it

If you have `wp-cli`:

```bash
wp plugin activate labvuln --path=/path/to/wordpress
```

If not, write directly to `wp_options`:

```bash
PLUGIN_REL='labvuln/labvuln.php'
LEN=${#PLUGIN_REL}
SERIALIZED="a:1:{i:0;s:${LEN}:\"${PLUGIN_REL}\";}"

mysql -h <DB_HOST> -P <DB_PORT> -u <DB_USER> -p<DB_PASS> <DB_NAME> -e "
  UPDATE wp_options
     SET option_value = '${SERIALIZED}'
   WHERE option_name = 'active_plugins';
"
```

### 3. Verify it's reachable

```bash
curl -s 'http://127.0.0.1:8080/wp-admin/admin-ajax.php?action=labvuln_lookup&id=1' | head
```

Expected response: a JSON envelope with `sql`, `rows`, and `last_error` keys.

### 4. Run wpsqli against it

```bash
wpsqli pwn -u 'http://127.0.0.1:8080/wp-admin/admin-ajax.php?action=labvuln_lookup&id=1' \
           --param id --skip-recon --out-dir ./loot
```

## Cleanup

When you're done, deactivate and remove the plugin:

```bash
mysql -h <DB_HOST> -P <DB_PORT> -u <DB_USER> -p<DB_PASS> <DB_NAME> -e "
  UPDATE wp_options SET option_value='a:0:{}' WHERE option_name='active_plugins';
"
rm -rf /path/to/wordpress/wp-content/plugins/labvuln
```

## Why two anti-patterns and not one?

To exercise different parts of the wpsqli pipeline:

- Anti-pattern #1 lights up **detect**'s ERROR + BOOLEAN paths and **exploit**'s UNION dump path. Most plugin SQLi in the wild looks like this.
- Anti-pattern #2 exists to demonstrate that not every injection point is reachable via UNION. It's where the next round of `wpsqli` development goes — adding an `ORDER BY` vector to the detector and ERROR-based extraction payloads to the exploiter.

## A note on responsibility

This plugin is published as part of a security-research project. Running it against systems you don't own, or leaving it active on shared hosting, is your problem. Run it in an isolated VM, on `127.0.0.1`, with the firewall up. Delete it when you're done. The README ends with the cleanup steps for a reason.

---

*wpsqli — built by **Christ Jalabi**. MIT-licensed.*
