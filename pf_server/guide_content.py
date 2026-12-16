"""Website guides checked against the local Porn Fetch app.

See the private website notes for the source checklist. Dates change only with editorial updates.
The ordering is editorial priority, not a measured market-share claim.
"""

from .product_catalog import WEBSITE_SUPPORT_VERSION

GUIDE_PUBLISHED = "2026-10-25"
GUIDE_DATE = "2026-12-15"
GUIDE_VERSION = WEBSITE_SUPPORT_VERSION
NEW_PROVIDER_GUIDE = {"version": "4.0.0", "published": "2026-11-18", "updated": GUIDE_DATE}

# Each section contains a heading followed by independently authored paragraphs.
GUIDES = {
    "pornhub": {
        "name": "PornHub",
        "summary": "Save a video, fetch a playlist, or use supported account collections.",
        "intro": "Paste a PornHub video, Shorts, channel or playlist link into Porn Fetch. Choose the videos and quality, then start the download.",
        "sections": [
            ("PornHub video links, playlists, and model pages", [
                "For a normal video, copy the page address containing view_video.php?viewkey=… rather than a search result or the site’s homepage. The app also routes supported embed links and individual short or shorties links as videos.",
                "A public user page is not the same as that user’s uploaded-video tab. The selected tab and the upstream listing can affect which videos are returned. An empty listing does not necessarily mean the URL is malformed.",
            ]),
            ("Using your PornHub account", [
                "The account page supports watch history, recommendations, the subscription feed, and favorites after login. Choose PornHub there, connect your own account using a supported login method, then use the collection button you need.",
                "Porn Fetch’s license and a PornHub account are separate. An app license does not grant access to restricted website content. PornHub photo albums are supported in the CLI only; they are not a graphical-app download feature.",
            ]),
        ],
        "question": "Why does a PornHub profile return no videos?",
        "answer": "Check that you copied an individual profile rather than a directory, and that the selected page actually lists videos you can access. Profile photo, favorites, and shorts tabs are not accepted as ordinary video-profile inputs. Use the account page for your own favorites and the single-video input for an individual supported short.",
    },
    "xhamster": {
        "name": "XHamster",
        "summary": "Download videos and shorts, fetch profiles, or open your account playlists.",
        "updated": GUIDE_DATE,
        "description": "Use Porn Fetch to download a video from an XHamster link. See which video and Moments links work and how to save a file on Android or desktop.",
        "intro": "Copy the full XHamster video or Moment link. Open Add videos on your phone or Queue on desktop. Paste the link, select Get Video, then choose a quality and download.",
        "sections": [
            ("Which XHamster links should I use?", [
                "Individual links under videos or movies are video inputs. Supported moments and shorts links also go through the single-video workflow. Copy the item’s address rather than the page listing many shorts.",
                "Use the main creator, user or channel page. Photo, favorites and shorts tabs cannot load a profile’s videos.",
            ]),
            ("Downloading an XHamster account playlist", [
                "Open Account, connect XHamster and select Account playlist. Paste your own my/playlists link there.",
            ]),
        ],
        "question": "Why does my XHamster playlist link fail?",
        "answer": "Use the account page and confirm that the app has a working XHamster login. The general playlist input does not handle XHamster account playlists. Check that the playlist belongs to, or is accessible through, the connected account.",
    },
    "xvideos": {
        "name": "XVideos",
        "summary": "Save individual videos, fetch profiles and playlists, or connect an account.",
        "intro": "Paste the full XVideos link, choose a quality and download. For Watch later, history or likes, connect XVideos in Account.",
        "sections": [
            ("Videos, profiles, and playlists on XVideos", [
                "The video input accepts supported XVideos video and embedframe links. For a performer, model, profile, or channel page, use Model URL. The router also recognizes supported username-style profile addresses.",
                "Use Playlist URL for an individual playlist or supported favorite collection. A generic profile directory, search page, or category page is not a downloadable collection. XVideos Quickies links are not supported.",
            ]),
            ("Connecting an XVideos account", [
                "Choose XVideos on the app’s account page and use its supported session-token or browser-cookie login. Once connected, the page offers watch-later videos, watch history, and liked videos.",
                "A browser login does not automatically connect Porn Fetch. Keep session tokens and cookies private; enter them only in the app’s authentication workflow, not into this website or a support email.",
            ]),
        ],
        "question": "Can I download XVideos Quickies?",
        "answer": "No. The current URL router explicitly rejects Quickies links. Use a supported regular video-page URL; the existence of a short-video feature on the website does not mean it is supported in Porn Fetch.",
    },
    "eporner": {
        "name": "EPorner",
        "summary": "Save public videos and browse profiles, channels or your own playlists.",
        "updated": GUIDE_DATE,
        "description": "Download EPorner videos on Android, iPhone or desktop. Learn when 1080p needs sign-in and Premium, and what to do if the site limits requests.",
        "intro": "Copy the entire EPorner video link, keeping uppercase and lowercase letters in the ID. Choose up to 720p without signing in.",
        "sections": [
            ("Choosing an EPorner video or channel link", [
                "Supported video-address forms include video- followed by the video ID, hd-porn, embed, and localized porno-video paths. Copy the complete address so the video ID keeps its original letter casing.",
                "For user uploads, copy the /profile/ link. Performer and channel pages also work.",
            ]),
            ("EPorner quality depends on the available stream", [
                "For public videos at 1080p or higher, sign in to EPorner and activate Porn Fetch Premium. Both are required. The source must offer that quality.",
            ]),
        ],
        "question": "Will Premium unlock every EPorner resolution?",
        "answer": "No. Check the available streams. If EPorner returns HTTP 429, wait until the indicated retry time before trying again.",
    },
    "xnxx": {
        "name": "XNXX",
        "summary": "Save videos and browse profiles, likes and watch history.",
        "intro": "Paste the full XNXX video link to choose a quality. To see several videos, use the public profile link.",
        "sections": [
            ("Use a video page or an individual XNXX profile", [
                "Copy the complete video address, including its video identifier. The router recognizes supported video and video- address forms on XNXX hosts, including numbered xnxx domains.",
                "Likes and watch history can depend on data from the browser you used to watch the videos.",
            ]),
        ],
        "question": "Can I search XNXX from inside Porn Fetch?",
        "answer": "No. Find the video in your browser and paste its full URL into the app. Keyword search is intentionally unavailable in both the graphical app and the CLI.",
    },
    "spankbang": {
        "name": "SpankBang",
        "summary": "Save supported videos and fetch individual creator or channel pages.",
        "intro": "To download from SpankBang, copy the video page’s full address into Porn Fetch, fetch the video, and choose an available quality. Creator and channel pages use the profile workflow; general playlist downloading is not supported.",
        "sections": [
            ("SpankBang link types", [
                "The router accepts supported video, play, and embed paths containing a video ID. Some SpankBang video addresses contain playlist in the path; a link resolving to one video is still different from support for fetching an entire playlist.",
                "For a pornstar, profile, creator, or channel page, use Model URL. SpankBang sometimes puts an ID or locale before the profile type; the app handles supported forms. Use the individual page, not a directory listing.",
            ]),
        ],
        "question": "Can Porn Fetch download a whole SpankBang playlist?",
        "answer": "The current app does not advertise SpankBang playlist fetching. Use individual video links or a supported creator or channel page. SpankBang account login and photo albums are also unavailable.",
    },
    "youporn": {
        "name": "YouPorn",
        "summary": "Download videos, fetch collections, and understand the MP4 quality limitation.",
        "intro": "Porn Fetch supports individual YouPorn videos, performer and channel pages, and individual video collections. Start with the correct page URL, fetch the entries, then choose which videos to save on your device.",
        "sections": [
            ("YouPorn watch links and collections", [
                "Use a watch or embed link for a single video. Performer and channel pages belong in Model URL. For a collection, use Playlist URL with an individual collection address containing collections/videos/<numeric ID> or collection/videos/<numeric ID>.",
                "Choose an individual collection. Sign in to browse your own collections and favorites.",
            ]),
            ("Why a YouPorn MP4 can require Premium", [
                "Some YouPorn videos expose an MP4 without a known resolution. The app cannot treat an unknown resolution as a verified free-quality stream, so these MP4-only videos can require a Porn Fetch license even when you did not select a resolution above 720p.",
            ]),
        ],
        "question": "Why is this YouPorn video not available in the free tier?",
        "answer": "Check whether it is an MP4-only video with an unknown resolution. That case has a licensing restriction separate from choosing a known quality above 720p. A different video may expose known qualities the free tier can use.",
    },
    "beeg": {
        "name": "Beeg",
        "summary": "Download videos, browse creator pages or open your saved collections.",
        "intro": "Paste a Beeg video link or a creator’s page to load their videos. Sign in to see saved collections and the creators you follow.",
        "sections": [
            ("Keep the complete Beeg video address", [
                "Supported Beeg video paths contain a numeric video ID, either directly after the hostname or under video/. The ID can include a leading minus sign. Keep that sign and the rest of the page address when copying the link.",
            ]),
            ("If a Beeg video does not load", [
                "Check your content language settings. Requiring a specific language can prevent Beeg from loading.",
            ]),
        ],
        "question": "How do I load a Beeg creator page?",
        "answer": "Copy the creator’s main page. Use Model URL on mobile or paste the link into Queue on desktop.",
    },
    "porntrex": {
        "name": "PornTrex",
        "summary": "Save a video or fetch supported model and channel pages.",
        "intro": "To download a PornTrex video, paste its full video-page URL into Porn Fetch, fetch the video, and start a download at an available quality. Supported model and channel pages can also return a list of videos.",
        "sections": [
            ("PornTrex videos and model pages", [
                "Individual video URLs use video/<numeric ID>. Copy that page address rather than a listing or category link. For a model or channel, the router recognizes model, models, channel, and channels paths; use the profile input for those.",
                "Paste a playlist or member link to load public videos. Connect your account to select individual pictures from albums.",
            ]),
        ],
        "question": "Why does a PornTrex model fetch return fewer videos than expected?",
        "answer": "Check the result limit and filters. A channel can also have fewer public uploads than its total count suggests.",
    },
    "xfreehd": {
        "name": "XFreeHD",
        "summary": "Download individual videos; photo albums use the CLI.",
        "intro": "Porn Fetch can save individual XFreeHD videos from full video-page URLs. Fetch the video in the graphical app or CLI, review the available quality, and download it. Photo albums require the CLI.",
        "sections": [
            ("XFreeHD videos and quality names", [
                "Use an individual video/<numeric ID> address in the video workflow. XFreeHD uses SD and HD quality names; the app translates its selected quality for the provider. Those names should not be read as a promise of a particular pixel resolution.",
                "XFreeHD profiles, playlists, login, and shorts are unavailable in the current app. A creator listing is not a supported replacement for an individual video URL.",
            ]),
            ("XFreeHD photo albums in the CLI", [
                "For a supported album/<ID> page, open the terminal interface and choose Download Single URL. Album routing exists in the shared provider code, but the graphical app does not expose photo-album downloading.",
            ]),
        ],
        "question": "Why does an XFreeHD album not work in the graphical app?",
        "answer": "Photo albums are CLI-only. Use the command-line download workflow with the individual album URL. The graphical app’s XFreeHD support is for videos.",
    },
    "redtube": {
        "name": "RedTube",
        "summary": "Save individual videos and fetch supported playlists or profiles.",
        "intro": "Paste a RedTube video, playlist or profile link. Select the videos to save, then choose a quality.",
        "sections": [
            ("Pick the matching RedTube input", [
                "A normal RedTube video URL has a numeric path directly after the hostname. Use Video URL for that address. For an individual playlist, use Playlist URL rather than the video field.",
                "Open a channel, performer or user page to browse public uploads. Connect RedTube to browse your own playlists.",
                "Some numeric user pages expose playlists publicly while their video feed requires login. The app’s documented profile checks do not claim successful video-list coverage for that user-page case. Use an accessible individual video or a supported performer or channel page instead.",
            ]),
        ],
        "question": "Does a RedTube playlist start downloading as soon as I paste it?",
        "answer": "Fetching and downloading are separate steps. Fetch the individual playlist, review the returned entries, then start the selected downloads. Your result limit and filters can affect the list.",
    },
    "thumbzilla": {
        "name": "Thumbzilla",
        "summary": "Download videos or fetch individual playlists and supported profiles.",
        "intro": "To download a Thumbzilla video, copy its watch-page address and fetch it in Porn Fetch. You can also load an individual playlist or a supported performer, channel, or amateur page before choosing videos to download.",
        "sections": [
            ("Thumbzilla watch pages and playlists", [
                "Individual videos use watch/<numeric ID> page addresses. Playlist links use the separate playlist workflow. Copy the individual playlist address rather than the directory of playlists.",
                "The profile workflow recognizes pornstar, channel, and amateur pages. Thumbzilla does not have an account-login, shorts, or photo-album workflow in Porn Fetch, even though other providers have some of those features.",
            ]),
        ],
        "question": "Can I use my PornHub login for Thumbzilla in the app?",
        "answer": "The app does not expose a Thumbzilla account-login feature. Treat its supported public videos, profiles, and playlists as separate URL workflows rather than assuming another provider’s account features apply.",
    },
    "tube8": {
        "name": "Tube8",
        "summary": "Download supported videos and fetch individual performer or user pages.",
        "intro": "Use a video or profile link from tube8.com, tube8.fr or tube8.es. To browse your lists, connect your tube8.com account.",
        "sections": [
            ("Tube8 video and profile addresses", [
                "Supported single-video paths include porn-video/<numeric ID> and video/<numeric ID>. Performer, channel, amateur, user, and users pages use the profile workflow instead.",
                "User-page results depend on the upstream page and available listing. The app’s profile diagnostics document Tube8 user-feed limitations, so an empty result is not a guarantee of a malformed URL. Try an individual video you can access.",
                "Use a tube8.com account for favorites, history and subscriptions.",
            ]),
        ],
        "question": "What should I do when a Tube8 user page returns no videos?",
        "answer": "Confirm that it is an individual user page and review your result limit and filters. If the upstream listing is empty or unsupported, use a full individual video URL. Do not replace it with a search or directory page.",
    },
    "empflix": {
        "name": "EMPFlix",
        "summary": "Save individual videos and fetch supported profile or performer pages.",
        "intro": "Paste an EMPFlix video or channel link. Connect your account to browse playlists and subscriptions.",
        "sections": [
            ("Choosing an EMPFlix page URL", [
                "The router recognizes supported numeric video paths and legacy video<ID> or title-ID.html video addresses. Copy the full page URL rather than extracting a number from the title or substituting a category link.",
                "Open a profile, performer or channel page to load videos. Sign in for your own playlists.",
            ]),
        ],
        "question": "Does EMPFlix use the same profile inputs as TNAFlix?",
        "answer": "Both sites support profiles, performers and channels. Copy an individual page instead of the directory.",
    },
    "tnaflix": {
        "name": "TNAFlix",
        "summary": "Download individual videos or fetch supported profiles and channels.",
        "intro": "Porn Fetch saves supported TNAFlix videos from their full page URLs. You can also fetch supported profile, performer, and channel pages, then choose individual videos from the result list to download.",
        "sections": [
            ("TNAFlix video, profile, and channel links", [
                "Supported video forms include numeric video paths, legacy video<ID> links, and title-ID.html addresses. Keep the entire page address when copying it into the single-video input.",
                "Use a profile, performer, channel or featured category link. Sign in to browse your playlists.",
            ]),
        ],
        "question": "Why is a TNAFlix category link rejected?",
        "answer": "Open a featured category or a specific channel. General category directories and keyword searches are unsupported.",
    },
    "bellesa": {
        **NEW_PROVIDER_GUIDE,
        "name": "Bellesa",
        "summary": "Download videos or browse uploads from a channel or performer.",
        "intro": "Copy the full Bellesa video address. For a list of videos, copy a channel or performer link instead.",
        "sections": [
            ("Bellesa videos, channels and performers", [
                "Use /videos/<id> for an individual video. A title slug after the ID is optional. For profiles, use /channels/<handle> or /performers/<handle> on bellesa.co or www.bellesa.co.",
            ]),
        ],
        "question": "Why does the quality differ from the label on Bellesa?",
        "answer": "Porn Fetch shows the measured stream resolution. For example, a stream labeled 480 on Bellesa may appear as 450p in the app.",
    },
    "porn": {
        **NEW_PROVIDER_GUIDE,
        "name": "Porn.com",
        "summary": "Download native scenes or load a channel, performer or collection.",
        "intro": "Use a scene hosted on Porn.com. Links that send you to a different website may be skipped.",
        "sections": [
            ("Porn.com scenes and collections", [
                "For a video, copy a /scene/<id> link, including the title slug if present. Paste channel and performer links into Model URL. Paste collection links into Playlist URL.",
            ]),
        ],
        "question": "Why are some Porn.com entries missing?",
        "answer": "Only native Porn.com scenes are included. The app skips links to other websites before applying the free five-video preview.",
    },
    "porndoe": {
        **NEW_PROVIDER_GUIDE,
        "name": "Porndoe",
        "summary": "Download MP4 videos or load performer and channel uploads.",
        "intro": "Paste the full Porndoe video address. When the video loads, choose one of the available MP4 qualities.",
        "sections": [
            ("Porndoe video and profile URLs", [
                "Use /watch/<id> for videos. For performer and channel pages, paste /pornstars-profile/<slug> or /channel-profile/<slug> into Model URL. Localized Porndoe subdomains are supported.",
            ]),
        ],
        "question": "Which Porndoe page should I open to load multiple videos?",
        "answer": "Open an individual performer or channel page, then paste its address into Model URL. These are the supported multi-video inputs for Porndoe.",
    },
    "pornhat": {
        **NEW_PROVIDER_GUIDE,
        "name": "Pornhat",
        "summary": "Download individual videos or load a model or channel page.",
        "intro": "Paste the full Pornhat link to a video, model or channel. Links from pornhat.one are also supported.",
        "sections": [
            ("Pornhat video and profile URLs", [
                "Use /video/<slug> for videos, /models/<slug> for models and /sites/<slug> for channels. The app accepts pornhat.com, pornhat.one and the de, fr, it, es, pt and hi subdomains of pornhat.com.",
            ]),
        ],
        "question": "Which Pornhat page should I use to load a channel?",
        "answer": "Open the individual channel under /sites/<slug>, then paste its full address into Model URL.",
    },
    "redgifs": {
        **NEW_PROVIDER_GUIDE,
        "name": "RedGIFs",
        "summary": "Save video clips from watch pages, user profiles, niches and public collections.",
        "intro": "Paste a RedGIFs watch or embed link, or a direct MP4 link from media.redgifs.com. Then select the quality.",
        "sections": [
            ("RedGIFs users, niches and collections", [
                "Paste a /users/<name> profile into Model URL. Use Playlist URL for /niches/<id> pages or public /users/<name>/collections/<id> links.",
            ]),
        ],
        "question": "Why do some items from a RedGIFs collection disappear?",
        "answer": "Public collections skip still images. In Account you can save liked GIFs as MP4 and liked images as JPEG.",
    },
    "youjizz": {
        **NEW_PROVIDER_GUIDE,
        "name": "YouJizz",
        "summary": "Download videos or load public uploads, verified performer pages and numbered lists.",
        "intro": "Paste a YouJizz video or embed link. Public user pages, verified performer pages and supported numbered lists can load several videos.",
        "sections": [
            ("YouJizz videos, profiles and numbered lists", [
                "Video links use /videos/<slug>-<id>.html or /videos/embed/<id>. Open /profile/user/<id> or its /videos tab for public uploads. Copy performer links from the performer directory so the app can verify the /search/<name>-<page>.html address.",
                "Use Playlist URL for numbered popular, newest, top-rated, trending or HD lists. For example, /most-popular/1.html opens the first popular list page.",
            ]),
        ],
        "question": "Why was a YouJizz search link rejected?",
        "answer": "Porn Fetch verifies performer links against the performer directory. For a keyword search result, open a specific video and copy its video-page address.",
    },
}


def guide_path(provider):
    return f"/guides/download-{provider}-videos"


def guide_for_path(path):
    prefix, suffix = "/guides/download-", "-videos"
    if path.startswith(prefix) and path.endswith(suffix):
        return GUIDES.get(path[len(prefix):-len(suffix)])
    return None


# Related workflows, independent of provider insertion order or traffic volume.
RELATED_GUIDES = {
    "pornhub": ("xhamster", "xvideos", "youporn", "thumbzilla"),
    "xhamster": ("xvideos", "pornhub", "redtube", "porntrex"),
    "xvideos": ("xhamster", "pornhub", "youporn", "redtube"),
    "eporner": ("xnxx", "beeg", "xfreehd", "spankbang"),
    "xnxx": ("eporner", "spankbang", "beeg", "xfreehd"),
    "spankbang": ("xnxx", "eporner", "porntrex", "tube8"),
    "youporn": ("redtube", "thumbzilla", "pornhub", "xvideos"),
    "beeg": ("eporner", "xnxx", "xfreehd", "spankbang"),
    "porntrex": ("xhamster", "spankbang", "tnaflix", "empflix"),
    "xfreehd": ("beeg", "eporner", "xnxx", "porntrex"),
    "redtube": ("youporn", "thumbzilla", "tube8", "xvideos"),
    "thumbzilla": ("redtube", "youporn", "pornhub", "tube8"),
    "tube8": ("redtube", "thumbzilla", "empflix", "tnaflix"),
    "empflix": ("tnaflix", "tube8", "porntrex", "spankbang"),
    "tnaflix": ("empflix", "porntrex", "tube8", "spankbang"),
    "bellesa": ("porndoe", "pornhat", "porn", "eporner"),
    "porn": ("bellesa", "youjizz", "redgifs", "youporn"),
    "porndoe": ("pornhat", "bellesa", "eporner", "porntrex"),
    "pornhat": ("porndoe", "bellesa", "porn", "spankbang"),
    "redgifs": ("youjizz", "porn", "redtube", "youporn"),
    "youjizz": ("redgifs", "porn", "xvideos", "youporn"),
}
