# OCertMonitor — Certificate Transparency log monitor.
#
# Watches CT logs (crt.sh, Cert Spotter, Facebook CT) for certificates that
# target a brand's domains, scoring each for typosquatting and IDN / punycode
# homograph risk, with threat scoring, alerts and optional live TLS checks.
#
# Author  : khaled.s.haddad
# Website : owlsec.org

__version__ = "3.0"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
