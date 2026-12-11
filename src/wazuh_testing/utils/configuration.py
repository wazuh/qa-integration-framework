# Copyright (C) 2015-2023, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
import os
import json
import re
import xml.etree.ElementTree as ET

from copy import deepcopy
from typing import List, Union

import yaml

from wazuh_testing import DATA_PATH
from wazuh_testing.constants.paths import configurations as configuration_paths
from wazuh_testing.constants.paths.configurations import WAZUH_CONF_PATH, WAZUH_LOCAL_INTERNAL_OPTIONS

from . import file

def get_minimal_configuration():
    """Get the wazuh minimal configuration data: YAML on a manager, XML otherwise.

    Returns:
        List of str: Wazuh minimal configuration data.
    """
    template = 'all_disabled_wazuh.yml' if configuration_paths._is_manager else 'all_disabled_wazuh.conf'
    return file.read_file_lines(os.path.join(DATA_PATH, 'configuration_template', template))


def get_wazuh_conf() -> List[str]:
    """
    Get the current content of the configuration file (`wazuh-manager.yml` on a manager, `ossec.conf` on an agent).

    Returns
        List of str: A list containing all the lines of the configuration file.
    """
    return file.read_file_lines(WAZUH_CONF_PATH)


def write_wazuh_conf(wazuh_conf: Union[List[str], str]) -> None:
    """
    Write a new configuration file (`wazuh-manager.yml` on a manager, `ossec.conf` on an agent).

    Args:
        wazuh_conf (list or str): Lines to be written in the configuration file.
    """
    file.write_file(WAZUH_CONF_PATH, wazuh_conf)


class _YamlCoreLoader(yaml.SafeLoader):
    """Types plain scalars by the YAML 1.2 core schema, as the manager reads its configuration.

    PyYAML's own rules are YAML 1.1's: `yes` is a boolean, `017` an octal 15, `1:30` the integer 90 and
    `2026-12-11` a date, where the manager reads the strings `yes`, `1:30` and `2026-12-11` and the integer 17.
    """


_YamlCoreLoader.yaml_implicit_resolvers = {}
for _tag, _pattern, _first in (
        ('null', r'~|null|Null|NULL|', ['~', 'n', 'N', '']),
        ('bool', r'true|True|TRUE|false|False|FALSE', list('tTfF')),
        ('int', r'[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+', list('-+0123456789')),
        ('float', r'[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN)',
         list('-+.0123456789'))):
    _YamlCoreLoader.add_implicit_resolver('tag:yaml.org,2002:' + _tag, re.compile(f'^(?:{_pattern})$'), _first)


def _core_int(loader, node):
    text = loader.construct_scalar(node)
    return int(text[2:], 8 if text[1] == 'o' else 16) if text[:2] in ('0o', '0x') else int(text, 10)


_YamlCoreLoader.add_constructor('tag:yaml.org,2002:int', _core_int)


class _QuotedStringDumper(yaml.SafeDumper):
    """Dumps every string value double-quoted; keys stay plain unless PyYAML needs to quote them.

    PyYAML follows YAML 1.1 and leaves plain any string it would not read back as another type, while the manager
    types scalars by YAML 1.2: `0o17` or `1_000` written plain would reach the manager as integers.
    """

    def represent_dict(self, data):
        return yaml.MappingNode('tag:yaml.org,2002:map',
                                [(self.represent_scalar('tag:yaml.org,2002:str', key) if isinstance(key, str)
                                  else self.represent_data(key), self.represent_data(value))
                                 for key, value in data.items()])

    def represent_str(self, data):
        return self.represent_scalar('tag:yaml.org,2002:str', data, style='"')


_QuotedStringDumper.add_representer(dict, _QuotedStringDumper.represent_dict)
_QuotedStringDumper.add_representer(str, _QuotedStringDumper.represent_str)


def set_manager_conf(sections: dict, template: Union[List[str], str] = None) -> List[str]:
    """
    Set sections of the manager configuration (`wazuh-manager.yml`). Each section given replaces the whole
    top-level section of that name, or is appended when the document has none. The configuration is read with the
    manager's YAML 1.2 core typing, so the values of the other sections are written back unchanged.

    Args:
        sections (dict): Section name to its content, e.g. `{'remote': {'legacy': {'port': 1514}}}`.
        template (list of str or str, optional): Configuration to start from instead of the current file.

    Returns:
        List of str: Lines of the new configuration.

    Raises:
        ValueError: If the configuration is not a YAML mapping.
    """
    raw = get_wazuh_conf() if template is None else template
    document = yaml.load(''.join(raw) if isinstance(raw, list) else raw, Loader=_YamlCoreLoader) or {}
    if not isinstance(document, dict):
        raise ValueError('The manager configuration must be a YAML mapping')

    for name, content in sections.items():
        document[name] = deepcopy(content)

    # An unbounded width keeps each value on its line: PyYAML folds long quoted strings otherwise.
    return yaml.dump(document, Dumper=_QuotedStringDumper, sort_keys=False, default_flow_style=False,
                     width=float('inf')).splitlines(keepends=True)


def set_section_wazuh_conf(sections: List[dict], template: List[str] = None) -> List[str]:
    """
    Set a configuration in a section of the agent's XML configuration. It replaces the content if it exists.
    The manager configuration is YAML: see `set_manager_conf`.

    Args:
        sections (list): List of dicts with section and new elements
        section (str, optional): Section of Wazuh configuration to replace. Default `'syscheck'`
        new_elements (list, optional) : List with dictionaries for settings elements in the section. Default `None`
        template (list of string, optional): File content template

    Returns:
        List of str: List of str with the custom Wazuh configuration.
    """

    def create_elements(section: ET.Element, elements: List):
        """
        Insert new elements in a Wazuh configuration section.

        Args:
            section (ET.Element): Section where the element will be inserted.
            elements (list): List with the new elements to be inserted.
        Returns:
            ET.ElementTree: Modified Wazuh configuration.
        """
        tag = None
        for element in elements:
            for tag_name, properties in element.items():
                tag = ET.SubElement(section, tag_name)
                new_elements = properties.get('elements')
                attributes = properties.get('attributes')
                if attributes is not None:
                    for attribute in attributes:
                        if isinstance(attribute, dict):  # noqa: E501
                            for attr_name, attr_value in attribute.items():
                                tag.attrib[attr_name] = str(attr_value)
                if new_elements:
                    create_elements(tag, new_elements)
                else:
                    tag.text = str(properties.get('value'))
                    attributes = properties.get('attributes')
                    if attributes:
                        for attribute in attributes:
                            if attribute is not None and isinstance(attribute, dict):  # noqa: E501
                                for attr_name, attr_value in attribute.items():
                                    tag.attrib[attr_name] = str(attr_value)
                tag.tail = "\n    "
        tag.tail = "\n  "

    def purge_multiple_root_elements(str_list: List[str], root_delimeter: str = "</wazuh_config>") -> List[str]:
        """
        Remove from the list all the lines located after the root element ends.

        This operation is needed before attempting to convert the list to ElementTree because if the ossec.conf had more
        than one `<wazuh_config>` element as root the conversion would fail.

        Args:
            str_list (list or str): The content of the ossec.conf file in a list of str.
            root_delimeter (str, optional: The expected string to identify when the first root element ends,
            by default "</wazuh_config>"

        Returns:
            list of str : The first N lines of the specified str_list until the root_delimeter is found. The rest of
            the list will be ignored.
        """
        line_counter = 0
        for line in str_list:
            line_counter += 1
            if root_delimeter in line:
                return str_list[0:line_counter]
        else:
            return str_list

    def purge_characters_for_xml(str_list: List[str]) -> List[str]:
        """
        Remove '&' from the str_list.

        This operation is necessary before trying to convert the list to ElementTree because the '&' need to be
        escaped so that XMLParser can read it.

        Args:
            str_list (list or str): List of str to be purge.

        Returns:
            list of str : List of str with the character '&' escaped to '&amp;'.
        """
        processed_list = []
        for string in str_list:
            # Replace '&' with '&amp;' if it is not followed by 'amp;'
            processed_string = string.replace('&', '&amp;').replace('&amp;', '&', string.count('&amp;'))
            processed_list.append(processed_string)

        return processed_list

    def to_elementTree(str_list: List[str]) -> ET.ElementTree:
        """
        Turn a list of str into an ElementTree object.

        As ElementTree does not support xml with more than one root element this function will parse the list first with
        `purge_multiple_root_elements` to ensure there is only one root element.

        Args:
            str_list (list of str): A list of strings with every line of the ossec conf.

        Returns:
            ElementTree: A ElementTree object with the data of the `str_list`
        """
        str_list = purge_multiple_root_elements(str_list)
        str_list = purge_characters_for_xml(str_list)
        return ET.ElementTree(ET.fromstringlist(str_list))

    def to_str_list(elementTree: ET.ElementTree) -> List[str]:
        """
        Turn an ElementTree object into a list of str.

        Args:
            elementTree (ElementTree): A ElementTree object with all the data of the ossec.conf.

        Returns:
            (list of str): A list of str containing all the lines of the ossec.conf.
        """
        return ET.tostringlist(elementTree.getroot(), encoding="unicode")

    def find_module_config(wazuh_conf: ET.ElementTree, section: str, attributes: List[dict]) -> ET.ElementTree:
        r"""
        Check if a certain configuration section exists in ossec.conf and returns the corresponding block if exists.
        (This extra function has been necessary to implement it to configure the wodle blocks, since they have the same
        section but different attributes).

        Args:
            wazuh_conf (ElementTree): An ElementTree object with all the data of the ossec.conf
            section (str): Name of the tag or configuration section to search for. For example: wodle
            attributes (list of dict): List with section attributes. Needed to check if the section exists with all the
            searched attributes and values. For example (wodle section) [{'name': 'syscollector'}]
        Returns:
            ElementTree: An ElementTree object with the section data found in ossec.conf. None if nothing was found.
        """
        if attributes is None:
            return wazuh_conf.find(section)
        else:
            attributes_query = ''.join([f"[@{attribute}='{value}']" for index, _ in enumerate(attributes)
                                        for attribute, value in attributes[index].items()])
            query = f"{section}{attributes_query}"

            try:
                return wazuh_conf.find(query)
            except AttributeError:
                return None

    # Get Wazuh configuration as a list of str
    raw_wazuh_conf = get_wazuh_conf() if template is None else template
    # Generate a ElementTree representation of the previous list to work with its sections
    wazuh_conf = to_elementTree(purge_multiple_root_elements(raw_wazuh_conf))
    for section in sections:
        attributes = section.get('attributes')
        section_conf = find_module_config(
            wazuh_conf, section['section'], attributes)
        # Create section if it does not exist, clean otherwise
        if not section_conf:
            section_conf = ET.SubElement(
                wazuh_conf.getroot(), section['section'])
            section_conf.text = '\n    '
            section_conf.tail = '\n\n  '
        else:
            prev_text = section_conf.text
            prev_tail = section_conf.tail
            section_conf.clear()
            section_conf.text = prev_text
            section_conf.tail = prev_tail

        # Insert section attributes
        if attributes:
            for attribute in attributes:
                if attribute is not None and isinstance(attribute, dict):  # noqa: E501
                    for attr_name, attr_value in attribute.items():
                        section_conf.attrib[attr_name] = str(attr_value)

        # Insert elements
        new_elements = section.get('elements', list())
        if new_elements:
            create_elements(section_conf, new_elements)

    return to_str_list(wazuh_conf)


def get_local_internal_options_dict():
    """Return the local internal options in a dictionary.

    Returns:
        dict: Local internal options.
    """
    local_internal_option_dict = {}
    with open(WAZUH_LOCAL_INTERNAL_OPTIONS, 'r') as local_internal_option_file:
        configuration_options = local_internal_option_file.readlines()
        for configuration_option in configuration_options:
            if not configuration_option.startswith('#') and not configuration_option == '\n':
                try:
                    option_name, option_value = configuration_option.split('=')
                    local_internal_option_dict[option_name] = option_value
                except ValueError:
                    raise ValueError('Invalid local_internal_option')

    return local_internal_option_dict


def set_local_internal_options_dict(dict_local_internal_options):
    """Set the local internal options using a dictionary.

    Args:
        local_internal_options_dict (dict): A dictionary containing local internal options.
    """
    with open(WAZUH_LOCAL_INTERNAL_OPTIONS, 'w') as local_internal_option_file:
        for option_name, option_value in dict_local_internal_options.items():
            local_internal_configuration_string = f"{str(option_name)}={str(option_value)}\n"
            local_internal_option_file.write(local_internal_configuration_string)


def expand_placeholders(mutable_obj, placeholders=None):
    """
    Search for placeholders and replace them by a value inside mutable_obj.

    Args:
        mutable_obj (mutable object):  Target object where the replacements are performed.
        placeholders (dict): Each key is a placeholder and its value is the replacement. Default `None`

    Returns:
        Reference: Reference to `mutable_obj`
    """
    placeholders = {} if placeholders is None else placeholders
    if isinstance(mutable_obj, list):
        for index, value in enumerate(mutable_obj):
            if isinstance(value, (dict, list)):
                expand_placeholders(
                    mutable_obj[index], placeholders=placeholders)
            elif value in placeholders:
                mutable_obj[index] = placeholders[value]

    elif isinstance(mutable_obj, dict):
        for key, value in mutable_obj.items():
            if isinstance(value, (dict, list)):
                expand_placeholders(
                    mutable_obj[key], placeholders=placeholders)
            elif value in placeholders:
                mutable_obj[key] = placeholders[value]

    return mutable_obj


def add_metadata(dikt, metadata=None):
    """
    Create a new key 'metadata' in dict if not already exists and updates it with metadata content.

    Args:
        dikt (dict):  Target dict to update metadata in.
        metadata (dict, optional):  Dict including the new properties to be saved in the metadata key.
    """
    if metadata is not None:
        new_metadata = dikt['metadata'] if 'metadata' in dikt else {}
        new_metadata.update(metadata)
        dikt['metadata'] = new_metadata


def process_configuration(config, placeholders=None, metadata=None):
    """
    Get a new configuration replacing placeholders and adding metadata.

    Both placeholders and metadata should have equal length.

    Args:
        config (dict): Config to be enriched.
        placeholders (dict, optional): Dict with the replacements.
        metadata (list of dict, optional): List of dicts with the metadata keys to include in config.

    Returns:
        dict: Dict with enriched configuration.
    """
    new_config = expand_placeholders(
        deepcopy(config), placeholders=placeholders)
    add_metadata(new_config, metadata=metadata)

    return new_config


def load_configuration_template(data_file_path, configuration_parameters=[], configuration_metadata=[]):
    """Load different configurations of Wazuh from a YAML file.

    Args:
        data_file_path (str): Full path of the YAML file to be loaded.
        configuration_parameters (list(dict)) : List of dicts where each dict represents a replacement.
        configuration_metadata (list(dict)): Custom metadata to be inserted in the configuration.

    Returns:
        list(dict): List containing wazuh configurations in dictionary form.

    Raises:
        ValueError: If the length of `params` and `metadata` are not equal.
    """
    if len(configuration_parameters) != len(configuration_metadata):
        raise ValueError(f"configuration_parameters and configuration_metadata should have the same data length "
                         f"{len(configuration_parameters)} != {len(configuration_metadata)}")

    configuration = file.read_yaml(data_file_path)

    return [process_configuration(configuration[0], placeholders=replacement, metadata=meta)
            for replacement, meta in zip(configuration_parameters, configuration_metadata)]


def get_test_cases_data(data_file_path):
    """Load a test case template file and get its data.

    Template example file: tests/integration/test_agentd/test_state/data/test_cases/wazuh_state_config_tests.yaml

    Args:
        data_file_path (str): Test case template file path.

    Returns:
        (list(dict), list(dict), list(str)): Configurations, metadata and test case names.
    """
    test_cases_data = file.read_yaml(data_file_path)
    configuration_parameters = []
    configuration_metadata = []
    test_cases_ids = []

    for test_case in test_cases_data:
        if test_case.get('metadata') is None:
            test_case['metadata'] = deepcopy(test_case['configuration_parameters'])
        configuration_parameters.append(test_case['configuration_parameters'])
        metadata_parameters = {
            'name': test_case['name'], 'description': test_case['description']}
        metadata_parameters.update(test_case['metadata'])
        configuration_metadata.append(metadata_parameters)
        test_cases_ids.append(test_case['name'])

    return configuration_parameters, configuration_metadata, test_cases_ids


def update_configuration_template(configurations, old_values, new_values):
    """Update the configuration templates with specific values. Useful for setting the configuration dynamically.
    Args:
        configurations (list(dict)): Configuration templates.
        old_values (list)): Values to be replace.
        new_values (list): New values.
    Raises:
        ValueError: If the number of values to replace are not the same.
    """
    if len(configurations) != len(old_values) != len(new_values):
        raise ValueError('The number of configuration and values items should be the same.')

    configurations_to_update = json.dumps(configurations)

    for old_value, new_value in zip(old_values, new_values):
        configurations_to_update = configurations_to_update.replace(old_value, new_value)

    return json.loads(configurations_to_update)
