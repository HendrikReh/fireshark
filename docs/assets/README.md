# Fireshark artwork

The [Hot Current logo](fireshark-logo.svg) has a transparent background. The
[original PNG](fireshark-logo.png) keeps the red background. The
[README banner](fireshark-banner.png) and the [GitHub social preview](social-preview.jpg)
use different layouts so the title fits each format.

## Browser icons

Copy [favicon.svg](favicon.svg) and [favicon.ico](favicon.ico) to the site's
public root and add these links to the HTML head. The ICO includes 16, 32 and
48 pixel sizes.

```html
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml" sizes="any">
```

## GitHub social preview

To update the 1280 × 640 preview, upload `social-preview.jpg` under
[Settings → General → Social preview](https://github.com/HendrikReh/fireshark/settings).
GitHub stores the uploaded copy separately from the repository.
