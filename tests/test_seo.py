"""Crawlability, metadata consistency, and the public guide surface."""

import json
import re
from collections import Counter
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import patch
from xml.etree import ElementTree

from _support import ServerTestCase, main
from pf_server.guide_content import CREATOR_IMPORTS, GUIDES, GUIDE_DATE, GUIDE_PUBLISHED, INPUT_FLAGS, guide_path
from pf_server.product_catalog import ACCOUNT_LISTS, WEBSITES, WEBSITE_SUPPORT_VERSION


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.meta = {}
        self.links = []
        self.ids = set()
        self.title = ""
        self.h1s = []
        self.structured = []
        self.canonical = None
        self.language = None
        self.alternates = {}
        self._tag = None
        self._text = ""
        self.feed(html)

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "meta":
            self.meta[attrs.get("name", attrs.get("property"))] = attrs.get("content")
        if tag == "html":
            self.language = attrs.get("lang")
        if tag == "a" and "href" in attrs:
            self.links.append(attrs["href"])
        if tag == "link" and attrs.get("rel") == "canonical":
            self.canonical = attrs["href"]
        if tag == "link" and attrs.get("rel") == "alternate" and "hreflang" in attrs:
            self.alternates[attrs["hreflang"]] = attrs["href"]
        if tag in {"title", "h1"} or (tag == "script" and attrs.get("type") == "application/ld+json"):
            self._tag, self._text = tag, ""

    def handle_data(self, data):
        if self._tag:
            self._text += data

    def handle_endtag(self, tag):
        if tag != self._tag:
            return
        if tag == "title":
            self.title = self._text
        elif tag == "h1":
            self.h1s.append(self._text)
        else:
            self.structured.append(json.loads(self._text))
        self._tag = None


class SEOTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.origin = "https://pornfetch.to"
        self.config = patch.dict(main.app.config, {
            "APP_DOMAIN": self.origin, "SEO_INDEXING_ENABLED": True,
            "NOWPAYMENTS_SANDBOX": True,
        })
        self.config.start()
        self.addCleanup(self.config.stop)

    def get(self, path, **kwargs):
        return self.client.get(path, base_url=self.origin, **kwargs)

    def test_public_indexing_is_independent_of_payment_testing(self):
        for sandbox in (True, False):
            with self.subTest(sandbox=sandbox), patch.dict(main.app.config, {"NOWPAYMENTS_SANDBOX": sandbox}):
                response = self.get("/")
                self.assertEqual(Page(response.text).meta["robots"], "index, follow")
                self.assertEqual(response.headers["X-Robots-Tag"], "index, follow")
                self.assertEqual(self.get("/sitemap.xml").status_code, 200)
                self.assertIn("Sitemap: https://pornfetch.to/sitemap.xml", self.get("/robots.txt").text)

    def test_staging_remains_crawlable_so_noindex_can_be_seen(self):
        with patch.dict(main.app.config, {"SEO_INDEXING_ENABLED": False}):
            for path in ("/", "/download", "/guides", guide_path("pornhub")):
                response = self.get(path)
                self.assertEqual(response.headers["X-Robots-Tag"], "noindex, nofollow")
                self.assertEqual(Page(response.text).meta["robots"], "noindex, nofollow")
                self.assertFalse(Page(response.text).alternates)
            self.assertEqual(self.get("/sitemap.xml").status_code, 404)
            robots = self.get("/robots.txt").text
            self.assertIn("Allow: /", robots)
            self.assertNotIn("Disallow: /", robots)
            self.assertNotIn("Sitemap:", robots)

    def test_every_supported_provider_has_an_accessible_accurate_guide(self):
        self.assertEqual({row[0] for row in WEBSITES}, {guide["name"] for guide in GUIDES.values()})
        titles, descriptions = set(), set()
        hub = Page(self.get("/guides").text)
        for provider, guide in GUIDES.items():
            with self.subTest(provider=provider):
                path = guide_path(provider)
                self.assertIn(path, hub.links)
                response = self.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn('id="age-overlay"', response.text)
                page = Page(response.text)
                self.assertEqual(len(page.h1s), 1)
                self.assertIn(guide["name"], page.h1s[0])
                self.assertEqual(page.canonical, self.origin + path)
                self.assertEqual(page.meta["robots"], "index, follow")
                self.assertNotIn("rating", page.meta)
                self.assertEqual(page.title, page.meta["og:title"])
                self.assertEqual(page.title, page.meta["twitter:title"])
                self.assertNotIn(page.title, titles)
                self.assertNotIn(page.meta["description"], descriptions)
                titles.add(page.title)
                descriptions.add(page.meta["description"])
                graph = page.structured[0]["@graph"]
                article = next(item for item in graph if item["@type"] == "Article")
                self.assertEqual(article["dateModified"], guide.get("updated", GUIDE_DATE))
                self.assertEqual(article["mainEntityOfPage"], page.canonical)
                crumbs = next(item for item in graph if item["@type"] == "BreadcrumbList")
                self.assertEqual(len(crumbs["itemListElement"]), 3)
                for link in page.links:
                    if link.startswith("#"):
                        self.assertIn(link[1:], page.ids)

    def test_sitemap_only_lists_indexable_successful_pages(self):
        root = ElementTree.fromstring(self.get("/sitemap.xml").data)
        namespace = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locations = [item.text for item in root.findall("s:url/s:loc", namespace)]
        self.assertEqual(len(locations), len(set(locations)))
        guide_urls = {self.origin + "/guides", *(self.origin + guide_path(key) for key in GUIDES)}
        self.assertEqual({url for url in locations if "/guides" in urlsplit(url).path}, guide_urls)
        for legal_path in ("/impress", "/privacy_policy", "/terms"):
            for prefix in ("", "/de", "/es", "/hi", "/zh-hans"):
                self.assertIn(self.origin + prefix + legal_path, locations)
            for prefix in ("/nl", "/bn", "/fr", "/pt-br"):
                self.assertNotIn(self.origin + prefix + legal_path, locations)
        page_titles = {}
        page_descriptions = {}
        for url in locations:
            with self.subTest(url=url):
                response = self.get(urlsplit(url).path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["X-Robots-Tag"], "index, follow")
                page = Page(response.text)
                self.assertEqual(page.canonical, url)
                self.assertNotIn("rating", page.meta)
                self.assertEqual(len(page.h1s), 1)
                for value, seen in ((page.title, page_titles), (page.meta["description"], page_descriptions)):
                    self.assertTrue(value.strip())
                    localized_values = seen.setdefault(page.language, set())
                    self.assertNotIn(value, localized_values)
                    localized_values.add(value)
                self.assertEqual(page.meta["description"], page.meta["og:description"])
                self.assertEqual(page.meta["description"], page.meta["twitter:description"])
        for private in ("/porn_fetch", "/buy_license", "/buy_card", "/download_license", "/checklist", "/download/catalog.json"):
            self.assertNotIn(self.origin + private, locations)

    def test_guide_content_metadata_and_link_examples(self):
        sitemap = ElementTree.fromstring(self.get("/sitemap.xml").data)
        last_modified = {
            entry.findtext("{*}loc"): entry.findtext("{*}lastmod")
            for entry in sitemap.findall("{*}url")
        }
        hub_html = unescape(self.get("/guides").text)
        for field in ("intro", "summary", "question", "answer"):
            self.assertEqual(len({guide[field] for guide in GUIDES.values()}), len(GUIDES))
        for provider, guide in GUIDES.items():
            with self.subTest(provider=provider):
                path = guide_path(provider)
                html = self.get(path).text
                page = Page(html)
                rendered = unescape(html)
                self.assertIn(guide["summary"], hub_html)
                self.assertEqual(page.h1s, [guide["title"]])
                self.assertIn(f'<p class="guide-lead">{guide["intro"]}</p>', rendered)
                self.assertEqual(rendered.count(guide["intro"]), 1)
                self.assertEqual(page.meta["description"], guide["description"])
                self.assertEqual(last_modified[self.origin + path], guide.get("updated", GUIDE_DATE))
                for heading, paragraphs in guide["sections"]:
                    self.assertIn(heading, rendered)
                    for paragraph in paragraphs:
                        self.assertIn(paragraph, rendered)
                for field in ("question", "answer"):
                    self.assertIn(guide[field], rendered)
                self.assertIn("Video URL", guide["links"])
                for label, paths in guide["links"].items():
                    self.assertIn(label, rendered)
                    self.assertIn(INPUT_FLAGS[label], rendered)
                    for example in paths:
                        self.assertIn(f"<code>{escape(example)}</code>", html)
                self.assertNotIn("guide-workflow", html)
                self.assertNotIn("guide-comparison", html)

    def test_download_pages_identify_the_platform_and_keep_channel_urls_canonical(self):
        expectations = {
            "/download": ("Download Porn Fetch", "SHA-256"),
            "/download/windows": ("Windows", "x64"),
            "/download/linux": ("Linux", "Wayland"),
            "/download/macos": ("macOS", "Apple Silicon"),
            "/download/android": ("Android", "APK"),
            "/download/ios": ("iPhone & iPad", "IPA"),
            "/download/cli": ("CLI", "terminal"),
        }
        hub = Page(self.get("/download").text)
        for prefix in ("", "/es", "/nl", "/bn", "/fr", "/pt-br"):
            for path, (heading, detail) in expectations.items():
                with self.subTest(path=prefix + path):
                    page = Page(self.get(prefix + path + "?channel=beta").text)
                    self.assertEqual(page.canonical, self.origin + prefix + path)
                    self.assertIn("/guides", page.links)
                    self.assertIn(path, hub.links)
                    if not prefix:
                        self.assertIn(heading, page.h1s[0])
                        self.assertIn(detail.lower(), page.meta["description"].lower())
                    else:
                        self.assertTrue(page.meta["description"].strip())
                        if detail != "terminal" or prefix != "/bn":
                            self.assertIn(detail.lower(), page.meta["description"].lower())

    def test_retired_guides_redirect_once_and_localized_pages_link_directly_to_english(self):
        from pf_server.website_locale import LANGUAGES

        paths = ["/guides", *(guide_path(key) for key in GUIDES)]
        for path in paths:
            response = self.get(path, headers={"Accept-Language": "de,fr,es"})
            page = Page(response.text)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(page.language, "en")
            self.assertFalse(page.alternates)
            self.assertEqual(page.canonical, self.origin + path)
            self.assertNotIn("language-picker", response.text)
        for code in LANGUAGES.keys() - {"en"}:
            home = self.get(f"/{code}/").text
            self.assertIn(f'href="/{code}/download"', home)
            for path in paths:
                with self.subTest(locale=code, path=path):
                    self.assertIn(f'href="{path}" hreflang="en" data-language-fallback', home)
                    self.assertNotIn(f'href="/{code}{path}"', home)
                    query = "?utm_source=test&value=one%20two"
                    response = self.get(f"/{code}{path}{query}")
                    self.assertEqual(response.status_code, 308)
                    self.assertEqual(response.location, path + query)
                    self.assertEqual(response.headers["X-Robots-Tag"], "noindex")
            self.assertEqual(self.get(f"/{code}" + guide_path("unknown")).status_code, 404)
        self.assertEqual(self.get("/unknown/guides").status_code, 404)
        head = self.client.head("/zh-hans/guides", base_url=self.origin)
        self.assertEqual(head.status_code, 308)
        self.assertEqual(head.location, "/guides")
        path = guide_path("eporner")
        onion = self.client.get("/de" + path, base_url=main.app.config["ONION_ORIGIN"])
        self.assertEqual(onion.status_code, 308)
        self.assertEqual(onion.location, path)

    def test_account_imports_are_distinct_from_list_access(self):
        self.assertEqual(CREATOR_IMPORTS, {
            "pornhub", "beeg", "empflix", "tnaflix", "eporner",
            "porntrex", "redgifs", "redtube", "tube8", "youporn",
        })
        self.assertLess(CREATOR_IMPORTS, ACCOUNT_LISTS.keys())
        for provider in GUIDES:
            with self.subTest(provider=provider):
                html = self.get(guide_path(provider)).text
                self.assertEqual('class="guide-import"' in html, provider in CREATOR_IMPORTS)
                self.assertEqual('id="account-heading"' in html, provider in ACCOUNT_LISTS)

    def test_41_account_lists_match_compatibility(self):
        self.assertEqual(WEBSITE_SUPPORT_VERSION, "4.1.0")
        expected = {"pornhub", "xhamster", "xvideos", "beeg", "eporner", "empflix",
                    "tnaflix", "porntrex", "redgifs", "redtube", "tube8", "xnxx", "youjizz", "youporn"}
        self.assertEqual(set(ACCOUNT_LISTS), expected)
        self.assertEqual({row[0] for row in WEBSITES if row[4] == "Yes"},
                         {GUIDES[key]["name"] for key in expected})
        for key, labels in ACCOUNT_LISTS.items():
            with self.subTest(provider=key):
                html = unescape(self.get(guide_path(key)).text)
                for label in labels:
                    self.assertIn(f"<li>{label}</li>", html)
        self.assertNotIn('id="account-heading"', self.get(guide_path("xfreehd")).text)
        self.assertIn("activate Porn Fetch Premium", self.get(guide_path("eporner")).text)
        self.assertIn("HTTP 429", self.get(guide_path("eporner")).text)

    def test_product_version_does_not_invent_release_or_translation(self):
        version = WEBSITE_SUPPORT_VERSION
        path = f"/releases/{version}"
        for unavailable in (False, True):
            data = {"releases": [], "unavailable": unavailable}
            with patch("pf_server.download_pages.load_catalog", return_value=data):
                page = Page(self.get("/de/").text)
                self.assertIn("/de/releases", page.links)
                self.assertNotIn(path, page.links)
                self.assertNotIn("/de" + path, page.links)
                app = next(item for item in page.structured[0]["@graph"] if item["@type"] == "SoftwareApplication")
                self.assertEqual(app["softwareVersion"], version)
                self.assertEqual(app["screenshot"], self.origin + "/static/media/downloads.png")
        release = {"version": version, "channel": "stable", "notes": "Release notes"}
        with patch("pf_server.download_pages.load_catalog", return_value={"releases": [release], "unavailable": False}):
            self.assertIn(path, Page(self.get("/de/").text).links)
            release["notes_i18n"] = {"de": "Versionshinweise"}
            self.assertIn("/de" + path, Page(self.get("/de/").text).links)

    def test_release_note_alternates_require_localized_content(self):
        release = {"version": "4.0.0", "notes": "Original notes", "channel": "stable",
                   "artifacts": [], "commit": "abcdef", "published_at": "2026-11-18"}
        data = {"releases": [release], "unavailable": False}
        with patch("pf_server.download_pages.load_catalog", return_value=data):
            self.assertEqual(self.get("/de/releases/4.0.0").status_code, 404)
            self.assertNotIn("de", Page(self.get("/releases/4.0.0").text).alternates)
            self.assertNotIn("/de/releases/4.0.0", self.get("/sitemap.xml").text)
            self.assertNotIn("Original notes", self.get("/de/releases").text)
            release["notes_i18n"] = {"de": "Deutsche Versionshinweise"}
            response = self.get("/de/releases/4.0.0")
            self.assertEqual(response.status_code, 200)
            self.assertIn("Deutsche Versionshinweise", response.text)
            page = Page(response.text)
            self.assertEqual(page.alternates["de"], self.origin + "/de/releases/4.0.0")
            self.assertEqual(set(page.alternates), {"en", "de", "x-default"})
            self.assertIn("2026-11-18", page.meta["description"])
            self.assertIn("Versionshinweise", page.meta["description"])
            self.assertIn("/de/releases/4.0.0", self.get("/sitemap.xml").text)

    def test_translation_catalogs_preserve_interpolation(self):
        from pf_server.website_locale import LANGUAGES, catalog_for

        pattern = re.compile(r"%\((\w+)\)s|%%")
        for locale in LANGUAGES:
            for source, translation in catalog_for(locale).items():
                with self.subTest(locale=locale, source=source):
                    self.assertTrue(translation.strip())
                    self.assertEqual(Counter(pattern.findall(translation)), Counter(pattern.findall(source)))
                    self.assertNotIn("%", pattern.sub("", translation))

    def test_compatibility_and_upgrade_help_in_each_language(self):
        from pf_server.website_locale import LANGUAGES, catalog_for, path_in_language

        legend = "Yes = supported · — = unavailable · Scroll horizontally on smaller screens →"
        for locale in LANGUAGES:
            with self.subTest(locale=locale):
                catalog = catalog_for(locale)
                yes = catalog.get("Yes", "Yes")
                self.assertNotEqual(yes, catalog.get("No", "No"))
                self.assertEqual(catalog.get(legend, legend).split("=")[0].strip(), yes)
                home = unescape(self.get(path_in_language("/", locale)).text)
                self.assertEqual(home.count(f'<td class="supported">{yes}</td>'),
                                 sum(row.count("Yes") for row in WEBSITES))
                help_page = unescape(self.get(path_in_language("/help", locale)).text)
                self.assertIn(catalog.get("Updating to Porn Fetch 4.1", "Updating to Porn Fetch 4.1"), help_page)
                for marker in (".unverified-", "settings.json", "config.ini", "Tor", "DNS", "HTTPS"):
                    self.assertIn(marker, help_page)
                self.assertIn(guide_path("eporner"), Page(help_page).links)

    def test_privacy_disclosure_in_published_languages(self):
        from pf_server.website_locale import path_in_language, published_languages

        with main.app.app_context():
            locales = published_languages("/privacy_policy")
        self.assertIn("es", locales)
        for locale in locales:
            with self.subTest(locale=locale), patch.dict(main.app.config, WEBSITE_REQUEST_ANALYTICS_ENABLED=True):
                html = self.get(path_in_language("/privacy_policy", locale)).text
                for field in ("GlitchTip", "errors.ops.echteralsfake.me", "PocketBase", "90", "4.1",
                              "Google Search Console", "PayWarp", "https://paywarp.app/privacy"):
                    self.assertIn(field, html)
                if locale != "en":
                    for fragment in ("Error reporting is optional", "I keep reports on my own",
                                     "GlitchTip is configured to retain", "Former visitor statistics",
                                     "Aggregate website request statistics", "PayWarp payments",
                                     "Tor payment restriction"):
                        self.assertNotIn(fragment, html)

    def test_translations_preserve_package_ids_commands_and_checksums(self):
        from pf_server.android_updates import ABIS
        from pf_server.website_locale import LANGUAGES, catalog_for

        tokens = (*ABIS, "ARMv7", "ARM64", "x64", "aarch64", "uname -m",
                  "QMaintenanceTool", "Porn_Fetch_CLI.py", "SHA-256", "Windows 10", "Android 9")
        for locale in LANGUAGES:
            catalog = catalog_for(locale)
            for abi in ABIS:
                self.assertEqual(catalog.get(abi, abi), abi, locale)
            for source, translation in catalog.items():
                for token in tokens:
                    if token in source:
                        self.assertIn(token, translation, (locale, source))

    def test_canonicals_drop_query_strings_and_ignore_forwarded_host_input(self):
        response = self.get(guide_path("pornhub") + "?utm_source=test", headers={"Host": "other.example"})
        self.assertEqual(response.status_code, 400)
        response = self.get(guide_path("pornhub") + "?utm_source=test", headers={"X-Forwarded-Host": "attacker.invalid"})
        self.assertEqual(Page(response.text).canonical, self.origin + guide_path("pornhub"))

    def test_www_redirect_preserves_path_and_query_only_for_safe_requests(self):
        path = guide_path("pornhub") + "?utm_source=test"
        response = self.client.get(path, base_url="https://www.pornfetch.to")
        self.assertEqual(response.status_code, 308)
        self.assertEqual(response.headers["Location"], self.origin + path)
        response = self.client.post("/checkout/start", base_url="https://www.pornfetch.to", json={})
        self.assertNotEqual(response.status_code, 308)

    def test_private_and_unknown_pages_are_not_indexable(self):
        for path in ("/porn_fetch", "/buy_license", "/download/catalog.json", "/ping"):
            response = self.get(path)
            self.assertIn("noindex", response.headers["X-Robots-Tag"])
        for path in (guide_path("missav"), guide_path("hqporner"), "/guides/download-PornHub-videos"):
            response = self.get(path)
            self.assertEqual(response.status_code, 404)
            self.assertIn("noindex", response.headers["X-Robots-Tag"])

    def test_guides_are_linked_from_existing_entry_pages(self):
        for path in ("/", "/help", "/download/windows"):
            self.assertIn("/guides", Page(self.get(path).text).links)
        home = Page(self.get("/").text)
        for provider in GUIDES:
            self.assertIn(guide_path(provider), home.links)

    def test_empty_and_unavailable_catalogs_do_not_invent_downloads(self):
        for unavailable, expected in ((False, "No website-hosted packages"), (True, "temporarily unavailable")):
            with patch("pf_server.guide_routes.load_catalog", return_value={"releases": [], "unavailable": unavailable}):
                response = self.get("/guides")
                self.assertIn(expected, response.text)
                self.assertNotIn('/downloads/3.9', response.text)

    def test_guides_link_to_shared_instructions_and_use_consistent_images(self):
        hub = Page(self.get("/guides").text)
        for link in hub.links:
            if link.startswith("#"):
                self.assertIn(link[1:], hub.ids)
        for platform in ("windows", "macos", "linux", "android", "ios", "cli"):
            self.assertIn("/download/" + platform, hub.links)
        for provider in GUIDES:
            response = self.get(guide_path(provider))
            page = Page(response.text)
            self.assertIn(f"Porn Fetch {WEBSITE_SUPPORT_VERSION}", response.text)
            self.assertNotIn("?channel=beta", response.text)
            self.assertIn("/download", page.links)
            for anchor in ("android", "iphone", "download-steps", "cli", "free-premium"):
                self.assertIn("/guides#" + anchor, page.links)
            for link in page.links:
                if link.startswith("/guides#"):
                    self.assertIn(link.split("#")[1], hub.ids)
            article = next(row for row in page.structured[0]["@graph"] if row["@type"] == "Article")
            self.assertEqual(article["datePublished"], GUIDES[provider].get("published", GUIDE_PUBLISHED))
            self.assertEqual(article["headline"], page.h1s[0])
            self.assertEqual(article["inLanguage"], "en")
            self.assertEqual(article["image"], page.meta["og:image"])
            self.assertEqual(page.meta["og:image"], page.meta["twitter:image"])
            self.assertEqual(page.meta["og:image:width"], "720")
            self.assertEqual(page.meta["og:image:height"], "1600")
            self.assertIn("Android", page.meta["og:image:alt"])
            image_path = Path(main.app.static_folder) / urlsplit(article["image"]).path.removeprefix("/static/")
            self.assertTrue(image_path.is_file())

    def test_android_screenshot_and_current_release_instructions(self):
        screenshot = "/static/media/android-account-4.1.0.png"
        html = self.get("/guides").text
        self.assertIn(f"Porn Fetch {WEBSITE_SUPPORT_VERSION}", html)
        self.assertNotIn("published beta", html)
        self.assertNotIn("old 3.8 release", html)
        self.assertIn("saved to your selected folder automatically", html)
        self.assertNotIn("A completed card also has", html)
        self.assertNotIn(screenshot, html)
        for stage in ("start", "add"):
            name = f"guide-android-{stage}-4.1.0"
            for filename in (f"{name}.png", f"web/{name}-720.webp"):
                self.assertIn(filename, html)
                self.assertTrue((Path(main.app.static_folder) / "media" / filename).is_file())
        self.assertIn("Expand Output", html)
        self.assertNotIn("3.9.1", html)
        self.assertIn("Ctrl+L", html)
        android = self.get("/download/android")
        self.assertIn(screenshot, android.text)
        for name in ("android-account-4.1.0", "guide-android-start-4.1.0"):
            for filename in (f"{name}.png", f"web/{name}-360.webp", f"web/{name}-720.webp"):
                self.assertIn(filename, android.text)
                self.assertTrue((Path(main.app.static_folder) / "media" / filename).is_file())
        self.assertIn("first five videos", self.get(guide_path("xvideos")).text)

    def test_shared_guide_covers_devices_account_access_and_library_tools(self):
        html = self.get("/guides").text
        self.assertLess(html.index('id="android"'), html.index('id="download-steps"'))
        self.assertLess(html.index('id="iphone"'), html.index('id="download-steps"'))
        self.assertLess(html.index('id="all-platforms"'), html.index('id="android"'))
        guide = html[html.index('<div class="video-guide">'):]
        self.assertLess(guide.index("Use Porn Fetch 4.1 or later on iOS 15+"), guide.index('href="/porn_fetch"'))
        self.assertIn('/download/ios', guide)
        self.assertIn('On My iPhone', guide)
        self.assertNotIn('does not work on iOS', guide)
        self.assertNotIn('guide-ios-', html)
        self.assertIn("Downloads/Porn Fetch", guide)
        for text in ("--model", "--playlist", "--resume", "Video selection", "Save sign-in",
                     "Import subscriptions into Creators", "Add and scan", "Quick check",
                     "Automatically download new videos", "Export for Jellyfin", "first five videos"):
            self.assertIn(text, guide)
        for image in ("filters.png", "accounts.png", "downloads.png"):
            self.assertIn("media/" + image, guide)
        self.assertIn("Android", Page(html).meta["description"])
        home = self.get("/").text
        self.assertNotIn('class="guide-surface', home)
        self.assertNotIn('/static/guides.js', home)
        self.assertNotIn('/static/guides.css', home)

    def test_android_availability_requires_a_non_experimental_package(self):
        def artifacts(releases, platform, kinds):
            return [{"experimental": False}] if platform == "android" else []

        with patch("pf_server.guide_routes.latest_artifacts", side_effect=artifacts):
            html = self.get("/guides").text
            self.assertNotIn("No Android APK is currently listed", html)
        with patch("pf_server.guide_routes.latest_artifacts", return_value=[{"experimental": True}]):
            html = self.get("/guides").text
            self.assertIn("No Android APK is currently listed", html)

    def test_excluded_legal_pages_omit_new_locales_and_use_fallback_links(self):
        excluded_paths = ("/impress", "/privacy_policy", "/terms")
        new_locales = ("nl", "bn", "fr", "pt-br")
        new_tags = {"nl", "bn", "fr", "pt-BR"}
        expected_tags = {"en", "de", "es", "hi", "zh-Hans", "x-default"}
        for path in excluded_paths:
            for locale in new_locales:
                with self.subTest(path=path, locale=locale):
                    self.assertEqual(self.get(f"/{locale}{path}").status_code, 404)
            page = Page(self.get(path).text)
            self.assertEqual(set(page.alternates), expected_tags)
            self.assertFalse(new_tags & set(page.alternates))
            for locale in new_locales:
                self.assertNotIn(f"/{locale}{path}", page.links)
        for locale in new_locales:
            home_html = self.get(f"/{locale}/").text
            for path in excluded_paths:
                with self.subTest(locale=locale, fallback_link=path):
                    self.assertIn(f'href="{path}" hreflang="en" data-language-fallback', home_html)
                    self.assertNotIn(f'href="/{locale}{path}"', home_html)

    def test_legal_pages_have_one_heading_and_transparency_redirect_works(self):
        for path in ("/privacy_policy", "/terms"):
            self.assertEqual(len(Page(self.get(path).text).h1s), 1)
        response = self.get("/transparency")
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response.headers["Location"], "https://docs.echteralsfake.me/transparency/")
        self.assertIn(response.headers["Location"], Page(self.get("/").text).links)

    def test_onion_guides_remain_public_read_only_and_unindexed(self):
        response = self.client.get(guide_path("pornhub"), base_url=main.app.config["ONION_ORIGIN"])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Robots-Tag"], "noindex, follow")
        self.assertEqual(Page(response.text).meta["robots"], "noindex, follow")
        self.assertEqual(Page(response.text).canonical, self.origin + guide_path("pornhub"))
