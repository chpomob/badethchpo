# Publishing to the CardputerZero AppStore

The AppStore release is driven by the official M5Stack tooling
(`czdev`). Your repository must be **public** on GitHub — it is used as the
build source.

## One-time setup

```bash
git clone https://github.com/CardputerZero/CardputerZero-AppBuilder
cd CardputerZero-AppBuilder
./czdev login    # GitHub OAuth device flow, stores a token in ~/.czdev
```

## Publish a version

1. Verify `app-builder.json` in this repository:
   - `store.author.github` and `store.source_repo` match your account,
   - `store.share_code` is a 4-character code, unique across the store,
   - `store.icon` and `store.screenshots` point to existing files
     (screenshots must be 320×170 PNG).
2. Build the package:

   ```bash
   cmake --workflow --preset cp0-cross-package
   # -> dist/BadEthChpo_1.1.0_rev1_arm64.deb
   ```

3. Publish (validates the `.deb`, then opens a publish PR against
   `CardputerZero/packages`):

   ```bash
   cd CardputerZero-AppBuilder
   ./czdev publish --deb /path/to/BadEthChpo_1.1.0_rev1_arm64.deb
   ```

4. When the PR is merged, the app appears in the AppStore; users install it
   from the store or with `sudo dpkg -i` on the `.deb`.

## Notes

- The package name (`badethchpo`) is **first-come, first-served**: publishing
  early protects the name. Ownership is bound to your GitHub login and
  enforced server-side.
- Metadata-only updates (listing text, screenshots, icon) are possible
  without a new `.deb`: `./czdev publish --meta-only`.
- The store CI can also build the `.deb` from your repository URL
  (AppBuilder → Actions → Build DEB Package), as long as `app-builder.json`
  is present.