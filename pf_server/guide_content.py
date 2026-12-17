"""English guides for Porn Fetch. Examples are URL shapes, never live media targets.

Check changes against the client's shared/provider_routing.py, account_capabilities.py
and the actual Queue, Account and Creators controls. Keep the original publication
date when editing an article. The first five entries are also linked on the homepage.
"""

from .product_catalog import WEBSITE_SUPPORT_VERSION

GUIDE_PUBLISHED = "2026-10-25"
GUIDE_DATE = "2026-12-17"
GUIDE_VERSION = WEBSITE_SUPPORT_VERSION
NEW_PROVIDER_GUIDE = {"version": "4.0.0", "published": "2026-11-18"}

# Sites with AccountProvider.creator_import in the 4.1 client. Personal lists
# alone do not imply that followed creators can be imported.
CREATOR_IMPORTS = {
    "pornhub", "beeg", "empflix", "tnaflix", "eporner",
    "porntrex", "redgifs", "redtube", "tube8", "youporn",
}

# The input names match Add videos on mobile. CLI album links use --url.
INPUT_FLAGS = {"Video URL": "--url", "Model URL": "--model", "Playlist URL": "--playlist", "Album (CLI)": "--url"}

GUIDES = {
    "pornhub": {
        "name": "PornHub",
        "title": "Save a PornHub video, Short or playlist",
        "summary": "Choose a single Short, a public playlist or a creator’s own uploads.",
        "description": "Download a PornHub video or Short with Porn Fetch. Choose between a model’s uploads, public videos and playlists, or import your subscriptions.",
        "intro": "For a single video, copy the address while the player is open. Keep the viewkey in the link. For a Short, open the individual clip before copying its address.",
        "links": {
            "Video URL": ("/view_video.php?viewkey=<key>", "/shorties/<id>", "/short/<id>", "/embed/<key>"),
            "Model URL": ("/model/<name>/videos/upload", "/pornstar/<name>", "/channels/<name>", "/users/<name>"),
            "Playlist URL": ("/playlist/<id>",),
            "Album (CLI)": ("/album/<id>",),
        },
        "sections": [
            ("Choose which videos belong in your archive", [
                "A model’s public videos and their own uploads can be different lists. On a model page, copy the Uploads tab ending in /videos/upload to request uploads specifically. A link ending in /videos requests the public list.",
                "If you paste the model’s main page, check Settings → Model videos. Uploaded means posts by the model’s account. Featured includes appearances on other accounts. Choose both to include the two groups. This setting applies to PornHub models.",
            ]),
            ("Check for new uploads", [
                "In Creators, adding a model defaults to uploads. If the count looks low, check which tab you added. Run Scan now, then compare the latest scan attempt with the last completed scan. An interrupted scan can leave the catalogue incomplete.",
            ]),
            ("Save a set you already picked", [
                "Open the public playlist and copy its own address. On desktop choose Load playlist, review the titles and use Download selected. To save one item from the list, open its player and use the viewkey link instead.",
                "For your own favorites, connect PornHub in Account and open Favorites. Subscription feed gives you a combined list. Import subscriptions into Creators keeps the followed sources separate so you can choose a folder and scan settings for each.",
            ]),
            ("Photo albums in the terminal", [
                "Use the full album address with --url. This starts the CLI gallery workflow. A profile’s Albums tab cannot be used as a video list.",
            ]),
        ],
        "question": "Why does a creator’s Shorts tab fail when an individual Short works?",
        "answer": "The app accepts individual /short/ and /shorties/ addresses. A profile tab listing many Shorts has no clip ID. Open the Short you want, then use Video URL.",
    },
    "xhamster": {
        "name": "XHamster",
        "title": "Download XHamster videos and Moments",
        "summary": "Open a Moment, find a creator’s uploads or load one of your own playlists.",
        "description": "Save an XHamster Moment or video, resolve a user page to a creator and load a personal playlist through Account in Porn Fetch.",
        "intro": "Open the Moment you want to keep. Its address should identify one clip under /moments/ or /shorts/. Add that link as a video, just as you would a full-length movie.",
        "links": {
            "Video URL": ("/videos/<slug>", "/movies/<slug>", "/moments/<id>", "/shorts/<id>"),
            "Model URL": ("/creators/<name>", "/users/<name>", "/pornstars/<name>", "/channels/<name>"),
        },
        "sections": [
            ("Find uploads behind a user page", [
                "Some users publish through a separate creator page. When you load a /users/ link, Porn Fetch looks for the linked creator in the user’s profile. If the list is empty, open the creator page on XHamster and copy its main address directly.",
                "To keep track of new releases, add that creator address in Creators on desktop or Android. A link to the creator’s Moments or photos tab will fail the video list check.",
            ]),
            ("Load a playlist you made", [
                "While signed in on XHamster, open the specific playlist under /my/playlists/ and copy the full URL. In Porn Fetch, connect the same account under Account → XHamster. For a password sign-in, use your email address. Choose Account playlist, paste the address there and load the videos.",
                "For a queue of everything you liked, use Liked videos instead. You can skip the playlist URL entirely. Review the loaded entries before starting a download.",
            ]),
        ],
        "question": "Why does the Playlist URL field reject my link?",
        "answer": "That field loads public lists. XHamster playlists need your account session. If the correct list still fails under Account, check that the signed-in user owns it and that the link ends with a specific playlist identifier.",
    },
    "xvideos": {
        "name": "XVideos",
        "title": "Download XVideos clips and public playlists",
        "summary": "Tell a video page from a Quickie and pick individual entries from a channel.",
        "description": "Check which XVideos links Porn Fetch accepts, select videos from a public playlist, and find Watch later, likes and history in your account.",
        "intro": "Use the regular XVideos player page or an embedframe link. If the address contains #quickies/, look for a separate full video page. Porn Fetch cannot load a Quickie from the feed.",
        "links": {
            "Video URL": ("/video.<id>/<title>", "/video<id>/<title>", "/embedframe/<id>"),
            "Model URL": ("/profiles/<name>", "/models/<name>", "/pornstars/<name>", "/channels/<name>", "/amateur-channels/<name>"),
            "Playlist URL": ("/playlist/<id>", "/favorite/<id>/<name>"),
        },
        "sections": [
            ("Pick only the entries you need", [
                "Copy the individual playlist URL, including its identifier. In the desktop Queue, open Video selection before loading the list. For example, set a minimum duration to leave out short previews, or narrow the titles to a series name.",
                "Choose Load playlist and check the returned rows. The free preview takes the first five videos before applying your filters. If all five are shorter than your minimum, the result can be empty. Clear the duration filter and load the same link again to check.",
            ]),
            ("Follow a channel that moved", [
                "An older /profiles/ address can lead to a channel. Porn Fetch checks the destination for a channel or amateur channel. If you have both addresses, use the final channel URL in Creators so you can recognize which source you saved.",
            ]),
            ("Recover something you watched", [
                "Connect your XVideos account, then load Watch history to find the title or Watch later to see the list you saved. For a video you marked with a like, use Liked videos. These account screens take the place of pasting a personal history URL.",
            ]),
        ],
        "question": "Can I paste several unrelated video links at once?",
        "answer": "In the CLI, repeat --url for each full video link in one command. With a public playlist, use --playlist once. A search results page cannot substitute for either input.",
    },
    "eporner": {
        "name": "EPorner",
        "title": "Download EPorner videos and choose a resolution",
        "summary": "Check the 1080p requirements, copy an upload list and handle a request limit.",
        "description": "Save an EPorner video at up to 720p without signing in. Check what 1080p requires, find uploaded videos and handle an HTTP 429 response.",
        "intro": "Copy the EPorner address exactly, including capital letters in the video ID. A localized /porno-video/ address works as it is. Public streams up to 720p don’t require an EPorner sign-in.",
        "links": {
            "Video URL": ("/video-<id>/<title>/", "/hd-porn/<id>/<title>/", "/embed/<id>/", "/porno-video/<id>/"),
            "Model URL": ("/profile/<name>/", "/profile/<name>/uploaded-videos/", "/channel/<name>/", "/pornstar/<name>/"),
        },
        "sections": [
            ("When the quality list stops at 720p", [
                "For 1080p or higher, sign in under Account → EPorner and activate Porn Fetch Premium. Both are required. If you saved the sign-in earlier, unlock it before loading the video again.",
                "Expand the video card on mobile or open the quality menu in the desktop row. Check what this particular upload offers. If the source tops out at 720p, signing in and activating Premium won’t add a 1080p stream.",
            ]),
            ("Separate uploads from saved videos", [
                "To get someone’s public uploads, use their profile or the Uploaded videos tab. The tab can include a page number. Leave the tabs for favorites and playlists out of the profile address.",
                "To open a list you saved yourself, go to Account → EPorner → Playlists, choose Browse and select one list. Watch later is a separate list. For updates from several followed profiles, import your subscriptions into Creators.",
            ]),
        ],
        "question": "What should I do about HTTP 429?",
        "answer": "EPorner is limiting requests. Stop repeated lookups and wait for the indicated retry time. Try one original video link before restarting a profile scan. A quality change or license upgrade will not clear a request limit.",
    },
    "xnxx": {
        "name": "XNXX",
        "title": "Save XNXX videos from a link, likes or history",
        "summary": "Bring back browser likes and recent views, or load a public profile.",
        "description": "Find XNXX videos you liked or recently watched, supply missing links or IDs from your browser and download individual videos or public uploads.",
        "intro": "If you have the player open, copy the full XNXX address and use Video URL. If you have lost the link, start with the browser where you watched the video. Your likes and recent views can be stored there.",
        "links": {
            "Video URL": ("/video-<id>/<title>", "/video<id>/<title>"),
            "Model URL": ("/profile/<name>", "/users/<name>", "/pornstar/<name>"),
        },
        "sections": [
            ("Recover your likes", [
                "Connect XNXX in Account. On desktop, Brave, Chrome, Edge, Opera and Vivaldi can supply browser lists. Check which browser the account panel names. If you liked a video in a different browser or on another device, the list here can be empty even after a successful sign-in.",
                "When the panel asks for links, paste the video links or IDs separated by spaces into Liked videos. This field accepts several IDs. The main video field expects a complete URL.",
            ]),
            ("Rebuild watch history", [
                "Watch history can combine recent browser views with entries from your XNXX account. If the panel offers a manual history field, leave it blank to request only server entries. Add links from your browser if you want to include recent local views.",
            ]),
            ("Keep a public profile for later", [
                "Use the person’s public user or performer page in Model URL. For repeat checks, add the profile manually in Creators on desktop or Android. XNXX likes do not create subscriptions.",
            ]),
        ],
        "question": "I only remember part of the title. Can I search for it?",
        "answer": "Find the video in your browser first. If you know the uploader, you can instead load their public profile and narrow the results with the desktop title filter. Video selection works within a listing and cannot search the entire website.",
    },
    "spankbang": {
        "name": "SpankBang",
        "title": "Save a SpankBang video from a player or profile",
        "summary": "Recognize a player link inside a playlist and find the corresponding creator.",
        "description": "Choose a SpankBang video, play or embed address in Porn Fetch. Learn why some links containing playlist load just one clip.",
        "intro": "On SpankBang, the video ID usually comes before /video/, /play/ or /embed/. Copy the whole address, including that first part. A title by itself cannot identify the clip.",
        "links": {
            "Video URL": ("/<id>/video/<title>", "/<id>/play/", "/<id>/embed/", "/<id>-<id>/playlist/<title>"),
            "Model URL": ("/creator/<name>", "/<id>/creator/<name>", "/profile/<name>", "/channel/<name>", "/pornstar/<name>"),
        },
        "sections": [
            ("Check what the player selected", [
                "When you open a clip from a playlist, the address can contain two IDs joined by a hyphen. The app treats that address as one player. Choose Get Video and check the returned title before saving.",
                "For a set of videos by the same person, open their profile from the player. Keep any leading path segment before /creator/ or /profile/. Paste the full link into the desktop Queue or the mobile Model URL field.",
            ]),
            ("Keep a small selection from several sources", [
                "If the clips belong to different uploaders, load the individual player pages one at a time. Leave the rows in Ready until you have the selection you want. On desktop check just those rows and choose Download selected. To keep similarly named files apart, set Custom Title formatting to $title - $video_id under Video selection → Output before adding the links.",
            ]),
        ],
        "question": "Can I load a private or saved playlist by signing in?",
        "answer": "Porn Fetch has no SpankBang sign-in or general playlist loader. For a public clip that fails, try its standalone video page. If that still fails, include the app version and error when reporting it.",
    },
    "youporn": {
        "name": "YouPorn",
        "title": "Download YouPorn videos and collections",
        "summary": "Choose a public collection or a saved list and check MP4 quality limits.",
        "description": "Find the right YouPorn collection link, load favorites from Account and diagnose MP4 files without a known resolution in Porn Fetch.",
        "intro": "Open the video collection you want and look for /videos/ followed by a number in its address. Use Playlist URL for the collection. A /watch/ link inside it will fetch only that video.",
        "links": {
            "Video URL": ("/watch/<number>/<title>/", "/embed/<number>/"),
            "Model URL": ("/pornstar/<name>/", "/channel/<name>/"),
            "Playlist URL": ("/collections/videos/<number>/", "/collection/videos/<number>/"),
        },
        "sections": [
            ("Choose between a shared link and a saved collection", [
                "With a public collection link, choose Load playlist on desktop or Get Videos on mobile. Check the titles, select the rows you want and start the download. The free public preview covers the first five entries.",
                "For a list in your account, connect YouPorn and open Collections. Choose Browse, select one collection, then Load videos. Account lists are exempt from the five-entry public preview. Access to each video is checked separately.",
            ]),
            ("Catch up on a subscription", [
                "In Account, open Subscriptions to choose a single followed source. To keep several sources up to date, import subscriptions into Creators instead. Your Favorites and Watch history can load directly without choosing a collection.",
            ]),
        ],
        "question": "Why does an MP4 ask for Premium even though I chose 720p?",
        "answer": "Some YouPorn videos expose only an MP4 with no known resolution. Porn Fetch cannot confirm it fits the free limit and requires Premium for that file. If the video offers a measured stream at 720p or below, select that stream instead.",
    },
    "beeg": {
        "name": "Beeg",
        "title": "Find and save Beeg videos from your feed",
        "summary": "Choose between a combined feed, one followed creator and a saved collection.",
        "description": "Download a Beeg video by its numeric address, open a saved collection or import followed creators into Porn Fetch for separate scans.",
        "intro": "For one video, copy the numeric link from Beeg. A minus sign can be part of the ID. For something you saved earlier, go straight to Account → Beeg and choose the list where you saved it.",
        "links": {
            "Video URL": ("/<number>", "/video/-<number>"),
            "Model URL": ("/<creator>",),
        },
        "sections": [
            ("Recognize a creator page", [
                "Look for a single name after beeg.com. A path containing only digits, even with a leading minus sign, identifies a video. Pages such as /following and /saved belong to your account. Open an individual creator from the feed to get a profile link.",
            ]),
            ("Choose the right feed", [
                "Following feed combines videos from the creators you follow. To see just one person’s posts, choose Followed creators, browse the list and load a single creator. You can also try their public creator page in Model URL.",
                "Open Saved videos for individual bookmarks. Under Saved collections, pick the collection by name before loading its entries. A collection copied from your Beeg account will not load in the public Playlist URL field.",
            ]),
            ("Give each creator a separate destination", [
                "Use Import subscriptions into Creators from the connected Beeg account. Open an imported source to review its folder and quality before starting the archive. Import again when you follow someone new. Existing subscriptions retain their settings.",
            ]),
        ],
        "question": "Why is a video missing from Saved videos?",
        "answer": "Likes, Watch later and saved collections are separate on Beeg. Load the list that matches the action you took on the site. If you have the player address, try a direct video lookup to check whether the item is still public.",
    },
    "porntrex": {
        "name": "PornTrex",
        "title": "Save PornTrex uploads, playlists and album images",
        "summary": "Distinguish member uploads from playlists and choose individual album images.",
        "description": "Load a PornTrex member’s public videos or a playlist, find subscribed albums and keep the image ID when copying a single picture link.",
        "intro": "Choose the member’s Videos tab for uploads, a playlist page for a curated set, or an open album image for one picture. Each address tells Porn Fetch to load a different kind of item.",
        "links": {
            "Video URL": ("/video/<number>/<title>/", "/albums/<number>/<name>/#image-<number>"),
            "Model URL": ("/members/<number>/videos/", "/models/<name>/", "/channels/<name>/"),
            "Playlist URL": ("/playlists/<number>/<name>/",),
        },
        "sections": [
            ("Get a member’s uploads", [
                "Use the numeric member ID, even when the page shows a display name. Copy the main member page or its /videos/ tab. If you want a list the member assembled, open that playlist and keep both its number and its name.",
            ]),
            ("Choose photos inside an album", [
                "Connect PornTrex under Account. Open Favorite albums for an album you saved, or Subscription albums for albums from people you follow. Choose Browse, pick an album and choose Load images. Select the pictures you want from the queue.",
                "PornTrex supplies original images only. If the shorter side is over 720 pixels, Premium is required. There is no smaller rendition to choose in the app.",
            ]),
            ("Keep video subscriptions separate", [
                "Open Subscription videos for a combined feed. Use Subscribed members to pick a person. Import those members into Creators to track uploads by source on desktop or Android.",
            ]),
        ],
        "question": "Why does a link to one picture open the wrong page?",
        "answer": "Check the end of the address. The #image- fragment and its number identify the selected picture. Copy the address with the picture open. Without that fragment you have the album page, which is not an individual media link.",
    },
    "xfreehd": {
        "name": "XFreeHD",
        "title": "Save an XFreeHD video or photo album",
        "summary": "Use the app for one video and the terminal for an album of photos.",
        "description": "Check XFreeHD video and album addresses, send several videos to the CLI and resume an interrupted photo album download in Porn Fetch.",
        "intro": "Look at the first part of the path. A /video/ page opens in the app. An /album/ page needs the command line, even when the video and the album have the same title.",
        "links": {
            "Video URL": ("/video/<number>/<title>",),
            "Album (CLI)": ("/album/<number>/<title>",),
        },
        "sections": [
            ("How XFreeHD interprets your quality choice", [
                "Keep the number after /video/ so the player identifies the right upload. XFreeHD uses two quality names. For a numeric selection below 720p, Porn Fetch requests SD. For 720p or above, it requests HD. The label alone doesn’t guarantee a particular file resolution.",
            ]),
            ("Save a photo album", [
                "Install the CLI and copy the album page address. In the example below, replace ALBUM_URL with that full address, keeping the quotes. The output folder is relative to the directory where you run the command.",
                "If the CLI reports a paused gallery, run porn-fetch-cli --resume from the same user profile. That command also resumes other paused jobs. Check which downloads you want to restart first.",
            ]),
        ],
        "command": 'porn-fetch-cli --url "ALBUM_URL" --output "./Photos"',
        "question": "Can I collect several XFreeHD videos from one profile?",
        "answer": "You need a separate player address for each video. Give the CLI one --url argument per link. A profile or search page will not expand into a list.",
    },
    "redtube": {
        "name": "RedTube",
        "title": "Build a download queue from RedTube",
        "summary": "Combine numbered videos, public playlists and entries from your personal lists.",
        "description": "Recognize a RedTube video ID, pick rows from a public playlist and load one subscribed channel or your liked videos in Porn Fetch.",
        "intro": "A RedTube player address can be as short as the site name followed by a number. Keep that number for a single video. To choose several entries, copy the playlist’s own link.",
        "links": {
            "Video URL": ("/<number>",),
            "Model URL": ("/amateur/<name>", "/pornstar/<name>", "/channel/<name>", "/users/<name>"),
            "Playlist URL": ("/playlist/<id>",),
        },
        "sections": [
            ("Turn a public playlist into a smaller queue", [
                "In the desktop Queue, paste the playlist’s own link. Look for Load playlist. If the button says Get Video, the browser probably gave you the current player’s numeric address.",
                "After the list loads, check the entries you want and choose Download selected. A Ready row means the app has prepared the item. The file appears in your destination after you start and finish the transfer.",
            ]),
            ("Find an old favorite or follow a channel", [
                "Connect RedTube under Account. Liked videos and Favorites are separate lists. Check Watch history if you remember playing the video but never saved it.",
                "For one subscription, choose Subscriptions and browse to the channel. To build a local library of followed sources, import subscriptions into Creators, then review the first scan before downloading.",
            ]),
        ],
        "question": "Why did only part of the playlist load?",
        "answer": "Check the free five-video preview first. Then look at Maximum results and any Video selection filters. To distinguish an unavailable item from a filter, load that video’s numeric address on its own.",
    },
    "thumbzilla": {
        "name": "Thumbzilla",
        "title": "Download Thumbzilla videos from public pages",
        "summary": "Use a numbered watch page, a performer archive or an individual playlist.",
        "description": "Choose a Thumbzilla watch, amateur, channel or playlist link. Track a public source locally without connecting a Thumbzilla account.",
        "intro": "Open a thumbnail to reach the player, then copy the page address containing /watch/ and a number. If your link ends in an image extension such as .jpg, you copied the thumbnail itself.",
        "links": {
            "Video URL": ("/watch/<number>/<title>",),
            "Model URL": ("/pornstar/<name>", "/amateur/<name>", "/channel/<name>"),
            "Playlist URL": ("/playlist/<id>",),
        },
        "sections": [
            ("Choose the scope of the list", [
                "Use a performer or amateur page for one person, or the channel page for the publisher’s selection. On mobile all three go in Model URL. For a public playlist, open one named list and use Playlist URL. The playlist directory itself lacks an identifier.",
            ]),
            ("Return to a channel after a break", [
                "Add the channel in Creators and choose a destination. Run Scan now when you come back to update the catalogue. The status filter lets you look for new entries separately from completed ones.",
                "With Premium, Download all videos works across the whole catalogue, even while a status filter is active. If you only want a few entries, choose them individually. Completed and ignored entries are skipped by the bulk action.",
            ]),
        ],
        "question": "Can I sync Thumbzilla favorites?",
        "answer": "There is no Thumbzilla connection in Account. Use an accessible public URL. A local subscription checks the public source you supplied and does not read or change favorites on the site.",
    },
    "tube8": {
        "name": "Tube8",
        "title": "Download Tube8 videos and import subscriptions",
        "summary": "Use regional player links and connect a tube8.com account for followed channels.",
        "description": "Save Tube8 videos from .com, .fr or .es, open a public user’s uploads and import followed performers and channels into Porn Fetch.",
        "intro": "A public player link from tube8.com, tube8.fr or tube8.es can go straight into Porn Fetch. Keep the domain you opened. Personal lists use a separate tube8.com sign-in.",
        "links": {
            "Video URL": ("/porn-video/<number>/<title>", "/video/<number>/"),
            "Model URL": ("/users/<name>", "/channel/<name>", "/pornstar/<name>", "/amateur/<name>"),
        },
        "sections": [
            ("Save videos from one page", [
                "Paste the full player URL, including its number, to choose a single quality. To see more from the same source, follow the uploader or channel link on Tube8, then load that page as a profile. There is no general Tube8 playlist input.",
            ]),
            ("Bring followed channels into Creators", [
                "Connect Tube8 in Account using your tube8.com session. Under Subscriptions, browse to a source to load it once. To follow the full set locally, choose Import subscriptions into Creators. This includes followed performers and channels.",
                "Run the import again after following more people. Existing subscriptions keep their folder and quality settings. Use Scan now on an existing subscription to look for new uploads from that source.",
            ]),
        ],
        "question": "Why can I download a video but see no watch history?",
        "answer": "Public player access does not sign you in. Check that the tube8.com account is connected and unlocked, then open Watch history. Favorites is a separate list for items you explicitly saved.",
    },
    "empflix": {
        "name": "EMPFlix",
        "title": "Save EMPFlix videos and personal playlists",
        "summary": "Recognize different player addresses and load a playlist from your account.",
        "description": "Open EMPFlix video pages with a numeric ID, choose a profile or channel, and load saved playlists, favorites and Watch later through Porn Fetch.",
        "intro": "EMPFlix player links can end in video followed by a number, or in a title and number ending in .html. Keep the number when you copy the URL. It identifies the video even when the path also contains a category.",
        "links": {
            "Video URL": ("/<category>/<title>/video<number>", "/videos/<title>-<number>.html"),
            "Model URL": ("/profile/<name>", "/pornstar/<name>", "/channel/<name>"),
        },
        "sections": [
            ("Save a personal playlist in order", [
                "Open Account → EMPFlix and connect your account. Choose Browse under Playlists, pick a list by name and load its videos. The app adds entries to your queue so you can select the files to keep. To preserve their list order on desktop, open Queue → Video selection → Output before loading the list and use $index - $title for Custom Title formatting. A link from your personal playlist screen will not work in the public playlist field.",
                "If you added a title to Watch later without creating a playlist, open that list directly. EMPFlix also keeps likes and favorites separate. Look in the list that matches the button you used.",
            ]),
            ("Collect new uploads from the same source", [
                "Follow the uploader link on a player page and check whether it leads to a profile, performer or channel. Use the resulting page in Creators. If you already follow several sources, import subscriptions from Account to avoid copying them one by one.",
            ]),
        ],
        "question": "Can I narrow a channel by the upload date?",
        "answer": "On desktop, set a date range in Video selection before loading the channel. If the results look incomplete, clear the date range and try a title filter. Some videos have incomplete publication information.",
    },
    "tnaflix": {
        "name": "TNAFlix",
        "title": "Save TNAFlix videos from channels and featured categories",
        "summary": "Choose a featured category, a specific channel or a personal playlist.",
        "description": "Load a TNAFlix featured category as a collection, check which subscriptions are categories and control scans of large lists in Porn Fetch.",
        "intro": "Use a channel for a single publisher’s uploads. For a broader selection, open one featured category on tnaflix.com. The app treats that category as a collection, even though its address looks different from a playlist.",
        "links": {
            "Video URL": ("/video<number>", "/videos/<title>-<number>.html"),
            "Model URL": ("/profile/<name>", "/pornstar/<name>", "/channel/<name>"),
            "Playlist URL": ("/<category>-porn/", "/<category>-porn/featured/<number>/"),
        },
        "sections": [
            ("Try a category before subscribing", [
                "Copy the category’s own address, including the -porn ending. On mobile choose Playlist URL. On desktop check for Load playlist. Start with a small Maximum results value in Settings if you want to inspect a few titles.",
                "For a playlist you made yourself, use Account → TNAFlix → Playlists and pick it from the list. Only the supported featured category format belongs in the public collection field.",
            ]),
            ("Check what an import will bring in", [
                "Browse Subscriptions in Account. Categories have a category label next to the name. Import subscriptions into Creators can bring in those categories as well as individual creators.",
                "A full category scan can span many pages. Leave automatic downloads off while checking the source. Scan now updates the catalogue so you can decide which entries to save.",
            ]),
        ],
        "question": "Why did my category link fail?",
        "answer": "Check that the domain is tnaflix.com or www.tnaflix.com and that you copied one category. A numbered featured page starts at 1. A category directory or keyword search does not identify a supported list. If you only need one item, open its player page instead.",
    },
    "bellesa": {
        **NEW_PROVIDER_GUIDE,
        "name": "Bellesa",
        "title": "Download a Bellesa scene or follow a performer",
        "summary": "Compare performer and channel links and understand measured video sizes.",
        "description": "Save a scene from bellesa.co, choose between a channel and a performer, and understand why a 480 stream may appear as 450p in Porn Fetch.",
        "intro": "On bellesa.co, open the scene itself. Keep the number after /videos/ when you copy the link. The title after that number is optional. Get Video lets you check the available sizes before saving.",
        "links": {
            "Video URL": ("/videos/<number>/<title>",),
            "Model URL": ("/channels/<name>", "/performers/<name>"),
        },
        "sections": [
            ("Follow the person or the publisher", [
                "A performer page collects appearances across scenes. A channel follows the publisher’s catalogue. Open the credit you care about and use its full address in Model URL. Keep any plus sign in the performer’s address.",
                "For separate archives, add the two pages as separate subscriptions in Creators and choose a destination for each. Check the first scan before downloading because the same scene can appear on both pages.",
            ]),
            ("Keep credits with the file", [
                "On desktop with Premium, choose Export for Jellyfin in Media Library Export before downloading. Bellesa can supply performer names, categories and a credited provider. The provider and the people appearing in a scene are separate credits. Missing credits stay empty.",
            ]),
        ],
        "question": "Why does a stream marked 480 show up as 450p?",
        "answer": "The app reports the measured video size. A source labeled 480 can contain a 450p stream. Selecting that entry saves the available stream at its actual size. There is no separate 480p file implied by the label.",
    },
    "porn": {
        **NEW_PROVIDER_GUIDE,
        "name": "Porn.com",
        "title": "Find downloadable scenes on Porn.com",
        "summary": "Separate native scenes from outbound links and identify ambiguous collections.",
        "description": "Recognize a native Porn.com scene, choose the correct input for a single-name URL and understand why some cards are skipped during download.",
        "intro": "Look for a Porn.com scene page with a numeric ID. Some cards send you to a different website. Those cards have no Porn.com stream for Porn Fetch to save.",
        "links": {
            "Video URL": ("/scene/<number>/<title>",),
            "Model URL": ("/<performer>", "/<channel>"),
            "Playlist URL": ("/<collection>",),
        },
        "sections": [
            ("When two addresses look alike", [
                "A channel, performer and collection can all have just one word after the domain. Open the page first and check what it lists. On mobile use Model URL for a channel or performer and Playlist URL for a collection.",
                "The desktop Queue may initially read a single-name address as a channel. If it reports a collection instead, use the CLI with --playlist or add the source under Creators. Creators checks the page type when you add it.",
            ]),
            ("Check the player before starting a large job", [
                "Try one /scene/ link and check the returned qualities. The optional title at the end of the link cannot make an unavailable scene playable. A page that sends you through /out/ is a referral.",
            ]),
        ],
        "question": "Why are there fewer videos in my queue than cards on the page?",
        "answer": "When loading a list, Porn Fetch skips outbound referrals and checks for playable scenes before applying the free five-video preview. A list made entirely of referrals can return no videos.",
    },
    "porndoe": {
        **NEW_PROVIDER_GUIDE,
        "name": "Porndoe",
        "title": "Save Porndoe videos by performer or channel",
        "summary": "Use a watch ID for one MP4 or build a list from a performer or publisher.",
        "description": "Download a Porndoe MP4, distinguish performer and channel addresses, then organize a local collection with folders and available cast metadata.",
        "intro": "Copy the /watch/ link with its letters and numbers intact. After Get Video, choose an available MP4 quality. For more scenes, follow one of the credits on the watch page.",
        "links": {
            "Video URL": ("/watch/<id>",),
            "Model URL": ("/pornstars-profile/<name>", "/channel-profile/<name>"),
        },
        "sections": [
            ("Choose one credit to build your list", [
                "A performer link starts with /pornstars-profile/. Use it to find other appearances by that person. A /channel-profile/ page lists releases from the channel, potentially with a different cast in each video.",
                "Use Model URL for either profile on mobile. On desktop, paste it into Queue and select Load channel. To keep only a recurring series from a busy channel, apply a title filter in Video selection before loading it.",
            ]),
            ("Organize the files by source", [
                "In Creators, name the subscription after the performer or channel and choose its folder. With Premium library export, Porndoe can also supply cast, tags and categories for a video. Check the exported fields before relying on them to organize a large archive.",
            ]),
        ],
        "question": "Can I use a list of search results as a playlist?",
        "answer": "Porndoe supports the two profile types shown here. For a selection that spans several channels, add the individual /watch/ links to the queue and start only the checked rows.",
    },
    "pornhat": {
        **NEW_PROVIDER_GUIDE,
        "name": "Pornhat",
        "title": "Save Pornhat videos from a model or site page",
        "summary": "Choose an individual model, recognize a publisher link and avoid directory pages.",
        "description": "Download from pornhat.com or pornhat.one, identify supported model and site links and keep publisher credits separate from performer names.",
        "intro": "For a single video, keep the full name after /video/. To browse more from a publisher, follow its /sites/ link. Porn Fetch reads that page as a channel.",
        "links": {
            "Video URL": ("/video/<title>/",),
            "Model URL": ("/models/<name>/", "/sites/<name>/"),
        },
        "sections": [
            ("Copy a model page from the directory", [
                "Select one person and copy the address after their page loads. The alphabetical index, updated models, favorites and numbered directory pages cannot identify a model. Remove any extra tab by going back to the main profile.",
                "On mobile use Model URL for both a model and a site. You can keep a link on pornhat.one or the German, French, Italian, Spanish, Portuguese or Hindi subdomain of pornhat.com.",
            ]),
            ("Keep the publisher with the scene", [
                "For an archive by publisher, add the /sites/ page to Creators. If you export metadata for Jellyfin, the app keeps channel credits apart from cast names when Pornhat supplies them. A promotional link to a pay site is not a channel input.",
            ]),
        ],
        "question": "Why does the address ending in /models/videos/ fail?",
        "answer": "That is a directory view. Open an individual name inside the directory, or return to the player and use its /video/ link to save just the scene you were watching.",
    },
    "redgifs": {
        **NEW_PROVIDER_GUIDE,
        "name": "RedGIFs",
        "title": "Save RedGIFs clips as MP4s and pictures as JPEGs",
        "summary": "Choose a clip, niche or collection and find still images in your account.",
        "description": "Save a RedGIFs clip or image, tell a user page from a nested collection, and check the actual resolution of vertical videos in Porn Fetch.",
        "intro": "The public video queue saves RedGIFs clips as MP4s and skips still images. To save pictures from a mixed collection, open the collection through Account.",
        "links": {
            "Video URL": ("/watch/<id>", "/ifr/<id>", "media.redgifs.com/<id>.mp4"),
            "Model URL": ("/users/<name>",),
            "Playlist URL": ("/niches/<name>", "/users/<name>/collections/<id>"),
        },
        "sections": [
            ("Read the full collection address", [
                "A user link and a user’s collection both begin with /users/. If the address continues with /collections/ and a collection ID, keep those parts and use Playlist URL. Removing them changes the request to the creator’s profile.",
                "Use Playlist URL for a niche as well. For a single clip, the watch page, the /ifr/ embed address and a direct MP4 on media.redgifs.com are supported.",
            ]),
            ("Find a missing picture", [
                "Connect RedGIFs in Account and choose Liked images → Load images. Use Liked GIFs for videos. For your own mixed collection, browse Collections and select it there. Images save as JPEGs. A picture over 720 pixels on its shorter side requires Premium.",
            ]),
        ],
        "question": "Why does my vertical clip show 480p when it is 854 pixels tall?",
        "answer": "Porn Fetch checks the dimensions of the actual file and uses the shorter side. A 480 × 854 portrait clip therefore appears as 480p. The site’s SD or HD label alone cannot tell you the exact resolution.",
    },
    "youjizz": {
        **NEW_PROVIDER_GUIDE,
        "name": "YouJizz",
        "title": "Download YouJizz videos and recover tab history",
        "summary": "Load a numbered list, verify a performer link or recover a recent session.",
        "description": "Save YouJizz videos from an open tab, a verified performer page or a numbered list. Recover missing watch history and use public profile sorting.",
        "intro": "Keep your YouJizz tab open if you plan to use Watch history. Recent views can belong to that tab. If you still have the player address, use its full .html link or the numbered embed link directly.",
        "links": {
            "Video URL": ("/videos/<title>-<number>.html", "/videos/embed/<number>"),
            "Model URL": ("/profile/user/<number>/videos", "/search/<name>-1.html"),
            "Playlist URL": ("/most-popular/1.html", "/newest-clips/1.html", "/top-rated-week/1.html", "/trending/1.html", "/highdefinition/1.html"),
        },
        "sections": [
            ("Recover the list from the right tab", [
                "In Account → YouJizz, load Watch history. If the wrong session appears or the browser list is unavailable, open the original tab’s developer tools on your computer. Find Session Storage for YouJizz and copy only the yjHistory value into the history field in the app.",
                "Keep that list private. Enter it only in the app. If you bookmarked the video in your account, check Favorites directly.",
            ]),
            ("Choose a public list", [
                "Use a numeric user profile for uploads. Its videos tab accepts the recent, views, rating and length order options. A subscription in Creators starts at the first page even when you copied a later numbered page. For popular, newest, trending, top-rated or HD lists, copy the numbered page including .html and use Playlist URL.",
            ]),
        ],
        "question": "Why is one /search/ address accepted and another rejected?",
        "answer": "YouJizz uses search-style addresses for its performer directory. Porn Fetch checks the name against that directory. Copy a performer’s link from there. An arbitrary keyword search will fail verification.",
    },
}


def guide_path(provider):
    return f"/guides/download-{provider}-videos"


def guide_for_path(path):
    prefix, suffix = "/guides/download-", "-videos"
    if path.startswith(prefix) and path.endswith(suffix):
        return GUIDES.get(path[len(prefix):-len(suffix)])
    return None
