# Giving a relay a new name

A relay can take a new DNS name and go on answering to its old one. Macs that joined at the old name, offload links and
tools set up with it carry on unchanged, for as long as the old name points at the relay.

1. Point the new name at the relay's host.
2. In `/var/lib/fleet-relay/relay.json`, put the new name in `host` and the old one in `old_host`, and restart
   `fleet-relay`. It gets a certificate for each on the first visit, and from then on answers to no other name.
3. Everyone signs in at the new name. **A passkey works only at the name it was made at**, so each person signs in there
   another way (GitHub, Google, a password) and adds a passkey. Someone with only a passkey first sets a password at the
   old name, under People. Saved screen sign-ins are locked with a passkey, so they are saved again too.
4. A GitHub app has one callback address: change it to the new name. GitHub sign-in works only at the name it has. Google
   allows both at once.
5. When everyone has moved, add `"redirect_old": true` and restart. Pages opened at the old name then go to the new one.
   What Macs and tools ask for never does.

Macs that join from now on are given the new name. To go back, put the old name in `host` again: a Mac that joined at
the new name needs that one as `old_host`.
