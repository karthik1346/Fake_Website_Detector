"""Unit tests for FeatureExtractor — run with `pytest`."""
from detector.features import FeatureExtractor
from detector import config


def feats(url):
    return FeatureExtractor(url).as_dict()


def test_column_order_matches_config():
    df = FeatureExtractor("https://example.com").to_dataframe()
    assert list(df.columns) == config.FEATURE_COLUMNS


# UCI convention: 1 = legitimate indicator, 0 = suspicious, -1 = phishing indicator

def test_ip_address_host():
    assert feats("http://192.168.4.21/login")["having_IP_Address"] == -1
    assert feats("https://example.com")["having_IP_Address"] == 1


def test_url_length_buckets():
    assert feats("https://a.com")["URL_Length"] == 1
    assert feats("https://example.com/" + "a" * 40)["URL_Length"] == 0
    assert feats("https://example.com/" + "a" * 80)["URL_Length"] == -1


def test_shortener():
    assert feats("https://bit.ly/3xYz")["Shortining_Service"] == -1
    assert feats("https://example.com")["Shortining_Service"] == 1


def test_at_symbol():
    assert feats("http://google.com@evil.com")["having_At_Symbol"] == -1
    assert feats("https://example.com")["having_At_Symbol"] == 1


def test_double_slash_redirect():
    assert feats("http://example.com//evil.com")["double_slash_redirecting"] == -1
    assert feats("https://example.com/path")["double_slash_redirecting"] == 1


def test_prefix_suffix():
    assert feats("https://paypal-secure.com")["Prefix_Suffix"] == -1
    assert feats("https://paypal.com")["Prefix_Suffix"] == 1


def test_subdomain_depth():
    assert feats("https://www.vit.ac.in")["having_Sub_Domain"] == 1      # .ac.in is one suffix
    assert feats("https://vtop.vit.ac.in")["having_Sub_Domain"] == 0
    assert feats("https://example.com")["having_Sub_Domain"] == 1
    assert feats("https://mail.google.com")["having_Sub_Domain"] == 0
    assert feats("https://login.secure.bank.example.com")["having_Sub_Domain"] == -1


def test_https_token():
    assert feats("https://example.com")["HTTPS_token"] == 1
    assert feats("http://example.com")["HTTPS_token"] == -1
    assert feats("https://https-paypal.com")["HTTPS_token"] == -1


def test_missing_scheme_is_normalised():
    fx = FeatureExtractor("example.com/login")
    assert fx.normalized_url == "http://example.com/login"
    assert fx.host == "example.com"
