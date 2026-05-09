"""
Known WordPress injection vectors. Each entry describes:
  - name: short id used by --vector
  - method: GET or POST
  - path: relative URL
  - params: parameters likely to be reflected in SQL
  - notes: where injection has historically appeared
"""

WP_VECTORS = [
    {
        "name": "search",
        "method": "GET",
        "path": "/",
        "params": ["s"],
        "notes": "Default search endpoint; reaches WP_Query meta_query in many themes.",
    },
    {
        "name": "post_id",
        "method": "GET",
        "path": "/",
        "params": ["p", "page_id", "cat", "tag_id", "author"],
        "notes": "Core query vars passed to WP_Query.",
    },
    {
        "name": "ajax",
        "method": "POST",
        "path": "/wp-admin/admin-ajax.php",
        "params": ["action", "id", "post_id", "user_id", "term_id", "orderby"],
        "notes": "Plugin-registered AJAX handlers commonly concatenate input into SQL.",
    },
    {
        "name": "rest_search",
        "method": "GET",
        "path": "/wp-json/wp/v2/search",
        "params": ["search", "type", "subtype", "per_page", "orderby"],
        "notes": "REST search endpoint; orderby has had historical CVEs.",
    },
    {
        "name": "rest_posts",
        "method": "GET",
        "path": "/wp-json/wp/v2/posts",
        "params": ["search", "include", "exclude", "orderby", "filter[meta_key]"],
        "notes": "REST posts; meta filters are juicy.",
    },
    {
        "name": "comment",
        "method": "POST",
        "path": "/wp-comments-post.php",
        "params": ["comment_post_ID", "comment_parent", "author", "email", "url", "comment"],
        "notes": "Stored / second-order vector via comment meta.",
    },
    {
        "name": "login",
        "method": "POST",
        "path": "/wp-login.php",
        "params": ["log", "pwd", "redirect_to"],
        "notes": "redirect_to and log have had CVEs in plugin auth flows.",
    },
    {
        "name": "xmlrpc",
        "method": "POST",
        "path": "/xmlrpc.php",
        "params": ["__xml_body__"],
        "notes": "XML body injection (wp.getUsersBlogs, wp.getCategories).",
    },
    {
        "name": "plugin_generic",
        "method": "GET",
        "path": "/wp-admin/admin.php",
        "params": ["page", "tab", "id", "action", "view"],
        "notes": "Plugin admin pages with raw $_GET concatenation.",
    },
]


def get_vector(name):
    for v in WP_VECTORS:
        if v["name"] == name:
            return v
    return None
