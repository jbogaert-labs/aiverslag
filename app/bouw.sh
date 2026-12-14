#!/bin/bash
# app/bouw.sh — bouwt de AI-verslag-app (APK) uit de bron naast dit script (src/) met de Android-SDK en de ondertekensleutel die
# android_app_install.sh de eerste keer installeerde, en zet ze klaar voor je telefoon: /opt/aiverslag/app/aiverslag.apk + apk.json
# (de app ziet de nieuwe versie bij haar volgende peiling en toont "nieuwe app-versie"). Updates MOETEN met dezelfde sleutel.
#   bash bouw.sh            (als root; ±30 s)
# Gebruikt door ext46_install.sh (na een geslaagde serverinstallatie, als de SDK er is). Eerste keer: bash android_app_install.sh.
set -euo pipefail
HIER=$(cd "$(dirname "$0")" && pwd)
SDK=${ANDROID_SDK:-/opt/android-sdk}
W=${AIV_APP_WERK:-/opt/aiverslag-app}
OUT=${AIV_APP_UIT:-/opt/aiverslag/app}
# AIV_APP_PAKKET=be.jbogaert.aiverslag.test: testversie met eigen pakketnaam, installeert NAAST de echte app (Waydroid/emulator)
REEKS=${AIV_APP_REEKS:-1.2}                      # 1.2 = ext46: Meteen melden, alarmscherm, knoppen, widget, offline, Keystore

PLAT=$SDK/platforms/android-36/android.jar
[ -f "$PLAT" ] || PLAT=$(find "$SDK/platforms" -mindepth 2 -maxdepth 2 -name android.jar 2>/dev/null | sort -V | tail -1 || true)
BT=$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -1 || true)
if [ -z "${PLAT:-}" ] || [ ! -f "$PLAT" ] || [ -z "${BT:-}" ] || [ ! -x "$BT/aapt2" ] || [ ! -x "$BT/d8" ] || [ ! -x "$BT/zipalign" ] \
   || [ ! -x "$BT/apksigner" ]; then
  echo "Geen Android-SDK in $SDK (platform + build-tools): eerst bash android_app_install.sh (die installeert ze)."; exit 3
fi
[ -f "$W/release.jks" ] && [ -f "$W/.kspass" ] || { echo "Geen ondertekensleutel in $W (release.jks): eerst bash android_app_install.sh."; exit 3; }
command -v javac >/dev/null || { echo "javac ontbreekt (default-jdk-headless)"; exit 3; }
[ -f "$HIER/src/AndroidManifest.xml" ] || { echo "Geen app-bron in $HIER/src"; exit 3; }

rm -rf "$W/src" "$W/build" && mkdir -p "$W/src" "$W/build/gen" "$W/build/classes" "$W/build/dex" "$OUT"
cp -a "$HIER/src/." "$W/src/"
VC=$(( 30000000 + ($(date +%s) - 1790000000) / 60 )); VN="$REEKS.$(date +%m%d%H%M)"     # stijgt elke minuut, altijd hoger dan de vorige
printf 'package be.jbogaert.aiverslag;\nfinal class Version {\n    static final int CODE = %s;\n    static final String NAME = "%s";\n}\n' "$VC" "$VN" \
  > "$W/src/java/be/jbogaert/aiverslag/Version.java"
echo ">>> app $VN ($VC) bouwen — platform $(basename "$(dirname "$PLAT")"), build-tools $(basename "$BT")"
"$BT/aapt2" compile --dir "$W/src/res" -o "$W/build/res.zip"
"$BT/aapt2" link -I "$PLAT" --manifest "$W/src/AndroidManifest.xml" -A "$W/src/assets" -o "$W/build/base.apk" --java "$W/build/gen" \
  --min-sdk-version 26 --target-sdk-version 36 --version-code "$VC" --version-name "$VN" \
  ${AIV_APP_PAKKET:+--rename-manifest-package "$AIV_APP_PAKKET"} "$W/build/res.zip"
# shellcheck disable=SC2046  # de lijst bronbestanden mag gesplitst worden (geen spaties in de paden)
javac -nowarn -Xlint:-options -encoding UTF-8 -source 8 -target 8 -bootclasspath "$PLAT" -d "$W/build/classes" $(find "$W/src/java" "$W/build/gen" -name '*.java')
# shellcheck disable=SC2046
"$BT/d8" --release --min-api 26 --lib "$PLAT" --output "$W/build/dex" $(find "$W/build/classes" -name '*.class')
python3 - "$W/build/base.apk" "$W/build/dex/classes.dex" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "a", zipfile.ZIP_DEFLATED) as z:
    z.write(sys.argv[2], "classes.dex")
PY
"$BT/zipalign" -p -f 4 "$W/build/base.apk" "$W/build/aligned.apk"
"$BT/apksigner" sign --ks "$W/release.jks" --ks-pass "file:$W/.kspass" --ks-key-alias aiverslag --out "$OUT/aiverslag.apk.nieuw" "$W/build/aligned.apk"
"$BT/apksigner" verify "$OUT/aiverslag.apk.nieuw"
mv -f "$OUT/aiverslag.apk.nieuw" "$OUT/aiverslag.apk"
rm -f "$OUT/aiverslag.apk.nieuw.idsig"
SHA=$(sha256sum "$OUT/aiverslag.apk" | cut -d' ' -f1)
printf '{"code": %s, "naam": "%s", "ts": %s, "sha256": "%s"}\n' "$VC" "$VN" "$(date +%s)" "$SHA" > "$OUT/apk.json.nieuw"
mv -f "$OUT/apk.json.nieuw" "$OUT/apk.json"
chmod 644 "$OUT/aiverslag.apk" "$OUT/apk.json"
echo ">>> klaar: $OUT/aiverslag.apk ($VN, $(( $(stat -c %s "$OUT/aiverslag.apk") / 1024 )) kB, sha256 ${SHA:0:16}…)"
