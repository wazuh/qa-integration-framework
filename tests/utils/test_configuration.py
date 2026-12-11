# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
"""Unit tests for the manager and agent configuration writers of wazuh_testing.utils.configuration."""

from unittest.mock import patch

import pytest
import yaml

from wazuh_testing.utils import configuration

MANAGER_TEMPLATE = """\
auth:
  disabled: false
  port: 1515
  use_source_ip: false
  purge: true
  ssl_manager_cert: "/etc/wazuh-manager/certs/remoted.pem"
cluster:
  name: "wazuh"
  nodes:
    - "127.0.0.1"
"""


def test_set_manager_conf_replaces_whole_section():
    """A given section replaces the whole section; the others and the key order are kept."""
    lines = configuration.set_manager_conf({'auth': {'port': 1516}}, template=MANAGER_TEMPLATE)

    document = yaml.safe_load(''.join(lines))
    assert document == {'auth': {'port': 1516}, 'cluster': {'name': 'wazuh', 'nodes': ['127.0.0.1']}}
    assert list(document) == ['auth', 'cluster']


def test_set_manager_conf_appends_missing_section():
    """A section the document does not have is appended at the end."""
    lines = configuration.set_manager_conf({'remote': {'legacy': {'port': 1514}}}, template=MANAGER_TEMPLATE)

    document = yaml.safe_load(''.join(lines))
    assert list(document) == ['auth', 'cluster', 'remote']
    assert document['remote'] == {'legacy': {'port': 1514}}


def test_set_manager_conf_quotes_every_string():
    """Strings are double-quoted, so the manager's YAML 1.2 typing reads them as strings; other types stay plain."""
    section = {'a': '0o17', 'b': '1_000', 'c': 'yes', 'd': '1h', 'e': True, 'f': 1515}

    lines = configuration.set_manager_conf({'test': section}, template='')

    assert lines == ['test:\n', '  a: "0o17"\n', '  b: "1_000"\n', '  c: "yes"\n', '  d: "1h"\n', '  e: true\n',
                     '  f: 1515\n']
    assert yaml.safe_load(''.join(lines)) == {'test': section}


def test_set_manager_conf_keeps_long_strings_on_one_line():
    """A long string is written on its own line, not folded."""
    ciphers = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:' * 2

    lines = configuration.set_manager_conf({'auth': {'ciphers': ciphers}}, template='')

    assert lines == ['auth:\n', f'  ciphers: "{ciphers}"\n']


def test_set_manager_conf_reads_text_or_lines():
    """The template can be the whole text or its lines."""
    sections = {'auth': {'disabled': True}}

    from_text = configuration.set_manager_conf(sections, template=MANAGER_TEMPLATE)
    from_lines = configuration.set_manager_conf(sections, template=MANAGER_TEMPLATE.splitlines(keepends=True))

    assert from_text == from_lines


def test_set_manager_conf_reads_current_file(tmp_path):
    """Without a template, the current configuration file is the starting point."""
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text(MANAGER_TEMPLATE)

    with patch('wazuh_testing.utils.configuration.WAZUH_CONF_PATH', str(conf)):
        lines = configuration.set_manager_conf({'auth': {'port': 1516}})

    assert yaml.safe_load(''.join(lines))['cluster'] == {'name': 'wazuh', 'nodes': ['127.0.0.1']}
    assert conf.read_text() == MANAGER_TEMPLATE


# Plain scalars that PyYAML's YAML 1.1 rules read differently from the manager's YAML 1.2 core typing.
AMBIGUOUS_TEMPLATE = """\
auth:
  port: 1515
remote:
  legacy:
    port: 01514
    connection_overtake_time: 0o74
  https:
    global_prefix: 1:30
    max_body_size: 0x100
cluster:
  name: yes
  node_name: 2026-12-11
  key: 1_000
  hidden: ~
logging:
  log_format: off
"""

# The same values as the manager reads them, as set_manager_conf writes them back.
AMBIGUOUS_UNCHANGED = """\
remote:
  legacy:
    port: 1514
    connection_overtake_time: 60
  https:
    global_prefix: "1:30"
    max_body_size: 256
cluster:
  name: "yes"
  node_name: "2026-12-11"
  key: "1_000"
  hidden: null
logging:
  log_format: "off"
"""


def test_set_manager_conf_keeps_the_other_sections_values_from_a_template():
    """Changing one section leaves the values of the others as the manager reads them."""
    lines = configuration.set_manager_conf({'auth': {'port': 1516}}, template=AMBIGUOUS_TEMPLATE)

    assert ''.join(lines) == 'auth:\n  port: 1516\n' + AMBIGUOUS_UNCHANGED


def test_set_manager_conf_keeps_the_other_sections_values_from_the_current_file(tmp_path):
    """The same holds when the starting point is the configuration file on disk."""
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text(AMBIGUOUS_TEMPLATE)

    with patch('wazuh_testing.utils.configuration.WAZUH_CONF_PATH', str(conf)):
        lines = configuration.set_manager_conf({'auth': {'disabled': True}})

    assert ''.join(lines) == 'auth:\n  disabled: true\n' + AMBIGUOUS_UNCHANGED


def test_set_manager_conf_rejects_non_mapping():
    """A configuration that is not a mapping is refused."""
    with pytest.raises(ValueError):
        configuration.set_manager_conf({'auth': {}}, template='- auth\n')


@pytest.mark.parametrize('is_manager, first_line', [(True, 'logging:\n'), (False, '<wazuh_config>\n')])
def test_minimal_configuration_by_role(is_manager, first_line):
    """A manager gets the YAML minimal configuration, anything else the XML one."""
    with patch('wazuh_testing.constants.paths.configurations._is_manager', is_manager):
        lines = configuration.get_minimal_configuration()

    assert lines[0] == first_line
    if is_manager:
        assert {'auth', 'cluster', 'remote'} <= set(yaml.safe_load(''.join(lines)))


def test_set_section_wazuh_conf_unchanged():
    """The agent's XML writer replaces a section as before."""
    template = ['<ossec_config>\n', '  <client>\n', '    <server>\n', '      <address>10.0.0.1</address>\n',
                '    </server>\n', '  </client>\n', '\n', '  <syscheck>\n', '    <disabled>yes</disabled>\n',
                '  </syscheck>\n', '</ossec_config>\n']
    sections = [{'section': 'syscheck', 'elements': [{'disabled': {'value': 'no'}}, {'frequency': {'value': 300}}]}]

    lines = configuration.set_section_wazuh_conf(sections, template=template)

    assert ''.join(lines) == ('<ossec_config>\n  <client>\n    <server>\n      <address>10.0.0.1</address>\n'
                              '    </server>\n  </client>\n\n  <syscheck>\n    <disabled>no</disabled>\n'
                              '    <frequency>300</frequency>\n  </syscheck>\n</ossec_config>')
