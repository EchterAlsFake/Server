"""Public website capabilities for Porn Fetch 4.1.0."""

WEBSITE_SUPPORT_VERSION = "4.1.0"

# Kept in sync with the app's shared provider catalog.
# Columns: name, videos, profiles, collections, login, shorts, photo albums.
WEBSITES = (
    ("PornHub", "Yes", "Yes", "Yes", "Yes", "Yes", "CLI only"),
    ("EPorner", "Yes", "Yes", "Account only", "Yes", "—", "—"),
    ("XNXX", "Yes", "Yes", "—", "Yes", "—", "—"),
    ("XVideos", "Yes", "Yes", "Yes", "Yes", "—", "—"),
    ("XHamster", "Yes", "Yes", "Account only", "Yes", "Yes", "—"),
    ("SpankBang", "Yes", "Yes", "—", "—", "—", "—"),
    ("YouPorn", "Yes", "Yes", "Yes", "Yes", "—", "—"),
    ("Beeg", "Yes", "Yes", "Account only", "Yes", "—", "—"),
    ("PornTrex", "Yes", "Yes", "Yes", "Yes", "—", "Account only"),
    ("XFreeHD", "Yes", "—", "—", "—", "—", "CLI only"),
    ("RedTube", "Yes", "Yes", "Yes", "Yes", "—", "—"),
    ("Thumbzilla", "Yes", "Yes", "Yes", "—", "—", "—"),
    ("Tube8", "Yes", "Yes", "—", "Yes", "—", "—"),
    ("EMPFlix", "Yes", "Yes", "Account only", "Yes", "—", "—"),
    ("TNAFlix", "Yes", "Yes", "Account only", "Yes", "—", "—"),
    ("Bellesa", "Yes", "Yes", "—", "—", "—", "—"),
    ("Porn.com", "Yes", "Yes", "Yes", "—", "—", "—"),
    ("Porndoe", "Yes", "Yes", "—", "—", "—", "—"),
    ("Pornhat", "Yes", "Yes", "—", "—", "—", "—"),
    ("RedGIFs", "Yes", "Yes", "Yes", "Yes", "—", "—"),
    ("YouJizz", "Yes", "Yes", "Yes", "Yes", "—", "—"),
)

# The purchase confirmation is a text snapshot. Derive its lists from the same
# rows as the compatibility table so that both describe the same release.
PRODUCT_SITES = {
    key: tuple(row[0] for row in WEBSITES if row[column] == value)
    for key, column, value in (
        ("videos", 1, "Yes"),
        ("profiles", 2, "Yes"),
        ("collections", 3, "Yes"),
        ("account_collections", 3, "Account only"),
        ("login", 4, "Yes"),
        ("shorts", 5, "Yes"),
    )
}

# Collection names follow the 4.1 app’s Account page, in display order.
ACCOUNT_LISTS = {
    "pornhub": ("Watch history", "Recommendations", "Subscription feed", "Favorites"),
    "beeg": ("Following feed", "Followed creators", "Saved videos", "Saved collections", "Liked videos", "Watch later"),
    "empflix": ("Watch later", "Watch history", "Liked videos", "Favorite videos", "Playlists", "Subscriptions"),
    "tnaflix": ("Watch later", "Watch history", "Liked videos", "Favorite videos", "Playlists", "Subscriptions"),
    "eporner": ("Subscriptions", "Watch later", "Favorite videos", "Watch history", "Playlists"),
    "porntrex": ("Playlists", "Favorite videos", "Favorite albums", "Subscribed members", "Subscription videos", "Subscription albums"),
    "redgifs": ("Liked GIFs", "Liked images", "Collections", "Following"),
    "redtube": ("Watch history", "Liked videos", "Favorites", "Playlists", "Subscriptions"),
    "tube8": ("Favorites", "Subscriptions", "Watch history"),
    "xnxx": ("Liked videos", "Watch history"),
    "youjizz": ("Watch history", "Favorites"),
    "xhamster": ("Liked videos", "Account playlist"),
    "xvideos": ("Watch later", "Watch history", "Liked videos"),
    "youporn": ("Collections", "Favorites", "Subscriptions", "Watch history"),
}
