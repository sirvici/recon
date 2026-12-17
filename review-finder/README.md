# Review Author Finder

A Chrome and Edge extension that searches the review author names shown on a Google Maps business page. Matches are highlighted on the page and listed in a small panel.

## Install

1. On the [repository page](https://github.com/sirvici/recon), choose **Code → Download ZIP**, then extract it. You can also clone the repository with Git.
2. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
3. Turn on **Developer mode**, then select **Load unpacked**.
4. Choose the extracted **`review-finder` folder** containing `manifest.json`. Select that folder, not the repository root.

## Search reviews

1. Open a business page on Google Maps. If you have a Google Maps share link, click the extension icon, paste the link, and select **Open map**. Once the business page loads, click the extension icon again.
2. Enter the review author's display name. Leave **Match part of a name** unchecked for a whole-name/word match, or check it to find text within a name (for example, `Ali` in `Alina`).
3. Select **Search reviews**. The extension tries to open the Reviews list, scroll through loaded reviews, highlight matches, and show them in an on-page panel.
4. Select a match in the panel to jump to that review. Use **Resume scanning** to continue or **Stop and close** to end the search.

The extension accepts Google Maps pages on `maps.google.com`, `maps.google.ca`, `google.com/maps`, and `google.ca/maps`. Its **Open map** button also accepts `maps.app.goo.gl` share links.

## Notes

- Google Maps loads reviews as you scroll. The extension reports how many reviews it checked, but it cannot guarantee that every review was available.
- If the extension says to reload the page, reload the Google Maps tab after installing or updating the extension, then try again.
- Google Maps can change its page structure. If no reviews are read, open the Reviews tab manually and retry.
