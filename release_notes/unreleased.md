**Unreleased**

* Migrated the WildFire connector to Splunk SOAR SDK 10.1.1 with Python 3.13 and 3.15 support; requires Splunk SOAR 7.0.0 or later.
* Pending file-URL detonations retain the submitted sample's MD5 and SHA-256 hashes.
* Added SDK-native report views with a simplified layout and complete WildFire report data.
* Added an SDK-native make request action for authenticated WildFire public API calls.
* Preserved OAuth2 (Strata Cloud Manager) authentication alongside legacy API-key authentication; OAuth2 requires an HTTPS service URL and verifies server certificates.
