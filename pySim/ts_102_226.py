# coding=utf-8
"""Utilities / Functions related to ETSI TS 102 226, Remote APDU structure for UICC based applications.

(C) 2023 by sysmocom - s.f.m.c. GmbH <info@sysmocom.de>
All Rights Reserved

Author: Andreas Eversberg

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 2 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://gnu.org>.
"""

from construct import *
from construct import Optional as COptional
from osmocom.construct import *
from osmocom.tlv import BER_TLV_IE

# ETSI TS 102 226 Section 8.2.1.3.2.4.1
MslParam = Enum(Int8ub, minimum_spi1=0x01)

# ETSI TS 102 226 Section 8.2.1.3.2.2.1
UiccToolkitApplicationSpecificParametersField = Struct(
    'priority_level'            / Default(Int8ub, 0x01),
    'max_timers'                / Default(Int8ub, 0x00),
    'max_menu_entry_text_len'   / Default(Int8ub, 0x00),
    'menu_entries'              / Default(PrefixedArray(Int8ub, Struct('position' / Int8ub, 'identifier' / Int8ub)),
                                [{'position': 0x00, 'identifier': 0x00}]),
    'max_channels'              / Default(Int8ub, 0x00),
    'msl'                       / Prefixed(Int8ub, COptional(Struct(
                                    'msl_param' / Default(MslParam, 'minimum_spi1'),
                                    'msl_data' / GreedyBytes,
                                    ))),
    'tar_list'                  / Prefixed(Int8ub, GreedyRange(Bytes(3))),
    'max_services'              / Default(Int8ub, 0x00),
)

# ETSI TS 102 226 Section 8.2.1.3.2.2
class UiccToolkitApplicationSpecificParameters(BER_TLV_IE, tag=0x80):
    _construct = UiccToolkitApplicationSpecificParametersField
