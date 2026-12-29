# APGO on F-Droid

F-Droid does not take finished APKs. It builds the app from the public source, signs
it with its own key and publishes it. This page is for people who work on that
build. If you only want the app, get it from
[apgoverlay.com](https://www.apgoverlay.com).

## How a release gets there

1. A release adds a tag (`vX.Y.Z`) and `android/app/version.properties`, with
   `versionName` and `versionCode`, to this repository.
2. F-Droid sees the tag, reads the version from that file, and builds the `fdroid`
   flavour with the recipe [`fdroid/org.apgo.app.yml`](../fdroid/org.apgo.app.yml).

A release usually reaches F-Droid users one to a few days after the tag.

## Two flavours

`fdroid` contains no Google code. Its Support screen shows links only. `play`
(Google Play, and the APK on the website) also has Google Play Billing.

```sh
APGO_FLAVOR=fdroid bash android/build-apk.sh     # the default is play
```

F-Droid signs with another key than the other builds, under the same package name
`org.apgo.app`. Android does not update one with the other: uninstall the app before
you move between them.

## The recipe

- To test it, install `fdroidserver`, copy the recipe to `metadata/org.apgo.app.yml`
  in a fork of [fdroiddata](https://gitlab.com/fdroid/fdroiddata), and run
  `fdroid lint org.apgo.app` and `fdroid build -v -l org.apgo.app`.
- The versions of Go (with its checksum) and gomobile are pinned, in the recipe and
  in `ios/core/go.mod`. Raise them together.
- The store texts are in
  [`fastlane/metadata/android/en-US/`](../fastlane/metadata/android/en-US/).
- By default the app contacts public BitTorrent trackers and public STUN servers.
  F-Droid may show a note about that.
