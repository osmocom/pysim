#!/usr/bin/env python3

# (C) 2025 by sysmocom - s.f.m.c. GmbH <info@sysmocom.de>
#
# Author: Neels Hofmeyr
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import enum
import io
import sys
import unittest
import json
from importlib import resources
from osmocom.utils import hexstr, h2b
from pySim.esim.saip import ProfileElementSequence
import pySim.esim.saip.personalization as p13n
import smdpp_data.upp

import xo
update_expected_output = False

def valstr(val):
    if isinstance(val, io.BytesIO):
        val = val.getvalue()
    if isinstance(val, bytearray):
        val = bytes(val)
    return f'{val!r}'

def valtypestr(val):
    if isinstance(val, dict):
        types = []
        for v in val.values():
            types.append(f'{type(v).__name__}')

        val_type = '{' + ', '.join(types) + '}'
    else:
        val_type = f'{type(val).__name__}'
    return f'{valstr(val)}:{val_type}'

class ConfigurableParameterTest(unittest.TestCase):

    def test_parameters(self):

        upp_fnames = (
                'SAIP2.1_gfmsuci.der',
                'TS48v5_SAIP2.1A_NoBERTLV.der',
                'TS48v5_SAIP2.3_BERTLV_SUCI.der',
               )

        class Paramtest:
            iff_present_default = False
            def __init__(self, param_cls, val, expect_val, expect_clean_val=None, iff_present=None):
                self.param_cls = param_cls
                self.val = val
                self.expect_clean_val = expect_clean_val
                self.expect_val = expect_val
                if iff_present is None:
                    iff_present = Paramtest.iff_present_default
                self.iff_present = iff_present

        param_tests = [
            Paramtest(param_cls=p13n.Imsi, val='123456',
                      expect_clean_val=str('123456'),
                      expect_val={'IMSI': hexstr('123456'),
                                  'IMSI-ACC': '0040'}),
            Paramtest(param_cls=p13n.Imsi, val=int(123456),
                      expect_val={'IMSI': hexstr('123456'),
                                  'IMSI-ACC': '0040'}),

            Paramtest(param_cls=p13n.Imsi, val='123456789012345',
                      expect_clean_val=str('123456789012345'),
                      expect_val={'IMSI': hexstr('123456789012345'),
                                  'IMSI-ACC': '0020'}),
            Paramtest(param_cls=p13n.Imsi, val=int(123456789012345),
                      expect_val={'IMSI': hexstr('123456789012345'),
                                  'IMSI-ACC': '0020'}),

            Paramtest(param_cls=p13n.Puk1,
                      val='12345678',
                      expect_clean_val=b'12345678',
                      expect_val='12345678'),
            Paramtest(param_cls=p13n.Puk1,
                      val=int(12345678),
                      expect_clean_val=b'12345678',
                      expect_val='12345678'),

            Paramtest(param_cls=p13n.Puk2,
                      val='12345678',
                      expect_clean_val=b'12345678',
                      expect_val='12345678'),

            Paramtest(param_cls=p13n.Pin1,
                      val='1234',
                      expect_clean_val=b'1234\xff\xff\xff\xff',
                      expect_val='1234'),
            Paramtest(param_cls=p13n.Pin1,
                      val='123456',
                      expect_clean_val=b'123456\xff\xff',
                      expect_val='123456'),
            Paramtest(param_cls=p13n.Pin1,
                      val='12345678',
                      expect_clean_val=b'12345678',
                      expect_val='12345678'),
            Paramtest(param_cls=p13n.Pin1,
                      val=int(1234),
                      expect_clean_val=b'1234\xff\xff\xff\xff',
                      expect_val='1234'),
            Paramtest(param_cls=p13n.Pin1,
                      val=int(123456),
                      expect_clean_val=b'123456\xff\xff',
                      expect_val='123456'),
            Paramtest(param_cls=p13n.Pin1,
                      val=int(12345678),
                      expect_clean_val=b'12345678',
                      expect_val='12345678'),

            Paramtest(param_cls=p13n.Adm1,
                      val='1234',
                      expect_clean_val=b'1234\xff\xff\xff\xff',
                      expect_val='1234'),
            Paramtest(param_cls=p13n.Adm1,
                      val='123456',
                      expect_clean_val=b'123456\xff\xff',
                      expect_val='123456'),
            Paramtest(param_cls=p13n.Adm1,
                      val='12345678',
                      expect_clean_val=b'12345678',
                      expect_val='12345678'),
            Paramtest(param_cls=p13n.Adm1,
                      val=int(123456),
                      expect_clean_val=b'123456\xff\xff',
                      expect_val='123456'),

            Paramtest(param_cls=p13n.AlgorithmID,
                      val='Milenage',
                      expect_clean_val=1,
                      expect_val='Milenage'),
            Paramtest(param_cls=p13n.AlgorithmID,
                      val='TUAK',
                      expect_clean_val=2,
                      expect_val='TUAK'),
            Paramtest(param_cls=p13n.AlgorithmID,
                      val='usim-test',
                      expect_clean_val=3,
                      expect_val='usim-test'),

            Paramtest(param_cls=p13n.AlgorithmID,
                      val=1,
                      expect_clean_val=1,
                      expect_val='Milenage'),
            Paramtest(param_cls=p13n.AlgorithmID,
                      val=2,
                      expect_clean_val=2,
                      expect_val='TUAK'),
            Paramtest(param_cls=p13n.AlgorithmID,
                      val=3,
                      expect_clean_val=3,
                      expect_val='usim-test'),

            Paramtest(param_cls=p13n.K,
                      val='01020304050607080910111213141516',
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.K,
                      val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.K,
                      val=bytearray(b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16'),
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.K,
                      val=io.BytesIO(b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16'),
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.K,
                      val=int(11020304050607080910111213141516),
                      expect_clean_val=b'\x11\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='11020304050607080910111213141516'),

            Paramtest(param_cls=p13n.Opc,
                      val='01020304050607080910111213141516',
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.Opc,
                      val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.Opc,
                      val=bytearray(b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16'),
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),
            Paramtest(param_cls=p13n.Opc,
                      val=io.BytesIO(b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16'),
                      expect_clean_val=b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16',
                      expect_val='01020304050607080910111213141516'),

            Paramtest(param_cls=p13n.SmspTpScAddr,
                      val='+1234567',
                      expect_clean_val=(True, '1234567'),
                      expect_val='+1234567'),
            Paramtest(param_cls=p13n.SmspTpScAddr,
                      val=1234567,
                      expect_clean_val=(False, '1234567'),
                      expect_val='1234567'),

            Paramtest(param_cls=p13n.TuakNumberOfKeccak,
                      val='123',
                      expect_clean_val=123,
                      expect_val='123'),
            Paramtest(param_cls=p13n.TuakNumberOfKeccak,
                      val=123,
                      expect_clean_val=123,
                      expect_val='123'),

            Paramtest(param_cls=p13n.MilenageRotationConstants,
                      val='0a 0b 0c 01 02',
                      expect_clean_val=b'\x0a\x0b\x0c\x01\x02',
                      expect_val='0a0b0c0102'),
            Paramtest(param_cls=p13n.MilenageRotationConstants,
                      val=b'\x0a\x0b\x0c\x01\x02',
                      expect_clean_val=b'\x0a\x0b\x0c\x01\x02',
                      expect_val='0a0b0c0102'),
            Paramtest(param_cls=p13n.MilenageRotationConstants,
                      val=bytearray(b'\x0a\x0b\x0c\x01\x02'),
                      expect_clean_val=b'\x0a\x0b\x0c\x01\x02',
                      expect_val='0a0b0c0102'),

            Paramtest(param_cls=p13n.MilenageXoringConstants,
                      val='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                          ' bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
                          ' cccccccccccccccccccccccccccccccc'
                          ' 11111111111111111111111111111111'
                          ' 22222222222222222222222222222222',
                      expect_clean_val=b'\xaa' * 16
                                       + b'\xbb' * 16
                                       + b'\xcc' * 16
                                       + b'\x11' * 16
                                       + b'\x22' * 16,
                      expect_val='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                                 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
                                 'cccccccccccccccccccccccccccccccc'
                                 '11111111111111111111111111111111'
                                 '22222222222222222222222222222222'),
            Paramtest(param_cls=p13n.MilenageXoringConstants,
                      val=b'\xaa' * 16
                          + b'\xbb' * 16
                          + b'\xcc' * 16
                          + b'\x11' * 16
                          + b'\x22' * 16,
                      expect_clean_val=b'\xaa' * 16
                                       + b'\xbb' * 16
                                       + b'\xcc' * 16
                                       + b'\x11' * 16
                                       + b'\x22' * 16,
                      expect_val='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                                 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
                                 'cccccccccccccccccccccccccccccccc'
                                 '11111111111111111111111111111111'
                                 '22222222222222222222222222222222'),

            Paramtest(param_cls=p13n.MncLen,
                      val='2',
                      expect_clean_val=2,
                      expect_val='2'),
            Paramtest(param_cls=p13n.MncLen,
                      val=3,
                      expect_clean_val=3,
                      expect_val='3'),

            Paramtest(param_cls=p13n.EuiccMandatoryServiceGetIdentity,
                      val='mandatory',
                      expect_clean_val=True,
                      expect_val='mandatory'),
            Paramtest(param_cls=p13n.EuiccMandatoryServiceGetIdentity,
                      val='optional',
                      expect_clean_val=False,
                      expect_val='optional'),

            Paramtest(param_cls=p13n.EuiccMandatoryServiceProfileA,
                      val='mandatory',
                      expect_clean_val=True,
                      expect_val='mandatory'),
            Paramtest(param_cls=p13n.EuiccMandatoryServiceProfileA,
                      val='optional',
                      expect_clean_val=False,
                      expect_val='optional'),

            Paramtest(param_cls=p13n.EuiccMandatoryServiceProfileB,
                      val='mandatory',
                      expect_clean_val=True,
                      expect_val='mandatory'),
            Paramtest(param_cls=p13n.EuiccMandatoryServiceProfileB,
                      val='optional',
                      expect_clean_val=False,
                      expect_val='optional'),
        ]

        Paramtest.iff_present_default = True

        sucici = {
             "prot_scheme_id_list": [
                 {"priority": 0, "identifier": 2, "key_index": 1},
                 {"priority": 1, "identifier": 1, "key_index": 2},
                 ],
             "hnet_pubkey_list": [
                 {"hnet_pubkey_identifier": 27,
                  "hnet_pubkey": "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4"},
                 {"hnet_pubkey_identifier": 30,
                  "hnet_pubkey": "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"},
                  ],
        }

        param_tests.extend([
            Paramtest(param_cls=p13n.SuciActive, val='SUCI-on',
                      expect_clean_val=True,
                      expect_val={'5G-SUCI-active': 'SUCI-on'}),
            Paramtest(param_cls=p13n.SuciActive, val='SUCI-off',
                      expect_clean_val=False,
                      expect_val={'5G-SUCI-active': 'SUCI-off'}),

            Paramtest(param_cls=p13n.SuciInUsim, val='SUCI-in-UE',
                      expect_clean_val=False,
                      expect_val={'5G-SUCI-in-USIM': 'SUCI-in-UE'}),
            Paramtest(param_cls=p13n.SuciInUsim, val='SUCI-in-USIM',
                      expect_clean_val=True,
                      expect_val={'5G-SUCI-in-USIM': 'SUCI-in-USIM'}),

            Paramtest(param_cls=p13n.SuciRi, val='123',
                      expect_clean_val='123',
                      expect_val={'5G-SUCI-RI': '123'}),
            Paramtest(param_cls=p13n.SuciRi, val='0',
                      expect_clean_val='0',
                      expect_val={'5G-SUCI-RI': '0'}),
            Paramtest(param_cls=p13n.SuciRi, val='9999',
                      expect_clean_val='9999',
                      expect_val={'5G-SUCI-RI': '9999'}),

            Paramtest(param_cls=p13n.SuciCalcInfoUe,
                      val=json.dumps(sucici),
                      expect_clean_val=sucici,
                      expect_val={'5G-SUCI-CalcInfo-UE': json.dumps(sucici)}),

            Paramtest(param_cls=p13n.SuciCalcInfoUsim,
                      val=json.dumps(sucici),
                      expect_clean_val=sucici,
                      expect_val={'5G-SUCI-CalcInfo-USIM': json.dumps(sucici)}),

            Paramtest(param_cls=p13n.GfmSuciRi, val='123',
                      expect_clean_val='123',
                      expect_val={'GFM-5G-SUCI-RI': '123'}),
            Paramtest(param_cls=p13n.GfmSuciRi, val='0',
                      expect_clean_val='0',
                      expect_val={'GFM-5G-SUCI-RI': '0'}),
            Paramtest(param_cls=p13n.GfmSuciRi, val='9999',
                      expect_clean_val='9999',
                      expect_val={'GFM-5G-SUCI-RI': '9999'}),

            Paramtest(param_cls=p13n.GfmSuciCalcInfoUe,
                      val=json.dumps(sucici),
                      expect_clean_val=sucici,
                      expect_val={'GFM-5G-SUCI-CalcInfo-UE': json.dumps(sucici)}),

            Paramtest(param_cls=p13n.Ehplmn, val='001-01',
                      expect_clean_val=b'\x00\xf1\x10',
                      expect_val={'EHPLMN': '001-01'}),
            Paramtest(param_cls=p13n.Ehplmn, val='123-456, 987-02',
                      expect_clean_val=bytes(h2b("216354" "89f720")),
                      expect_val={'EHPLMN': '123-456, 987-02'}),

            Paramtest(param_cls=p13n.EhplmnActive, val='active',
                      expect_clean_val=True,
                      expect_val={'EHPLMN-active': 'active'}),
            Paramtest(param_cls=p13n.EhplmnActive, val='inactive',
                      expect_clean_val=False,
                      expect_val={'EHPLMN-active': 'inactive'}),

            Paramtest(param_cls=p13n.EhplmnPi, val='no-preference',
                      expect_clean_val='no_preference',
                      expect_val={'EHPLMNPI': 'no-preference'}),
            Paramtest(param_cls=p13n.EhplmnPi, val='highest-prio',
                      expect_clean_val='display_highest_prio_only',
                      expect_val={'EHPLMNPI': 'highest-prio'}),
            Paramtest(param_cls=p13n.EhplmnPi, val='all',
                      expect_clean_val='display_all',
                      expect_val={'EHPLMNPI': 'all'}),

            Paramtest(param_cls=p13n.EhplmnPiActive, val='active',
                      expect_clean_val=True,
                      expect_val={'EHPLMNPI-active': 'active'}),
            Paramtest(param_cls=p13n.EhplmnPiActive, val='inactive',
                      expect_clean_val=False,
                      expect_val={'EHPLMNPI-active': 'inactive'}),

            Paramtest(param_cls=p13n.Pnn, val="Yoyodyne, Inc.; Yd",
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"}]'},
                        ),
            Paramtest(param_cls=p13n.Pnn, val="Dynacorp",
                      expect_clean_val=bytes.fromhex('430880c4bc3b3c7ecbe1'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Dynacorp"}]'},
                        ),

            Paramtest(param_cls=p13n.Pnn, val="Yoyodyne, Inc.; Yd\nDynacorp",
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932' '430880c4bc3b3c7ecbe1'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"},'
                        ' {"full_name_for_network": "Dynacorp"}]'},
                        ),

            Paramtest(param_cls=p13n.Pnn, val="Yoyodyne, Inc.",
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d7601'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}]'},
                        ),
            Paramtest(param_cls=p13n.Pnn,
                      val='{"full_name_for_network": "Yoyodyne, Inc.", "short_name_for_network": "Yd"}',
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"}]'},
                        ),

            Paramtest(param_cls=p13n.Pnn,
                      val=('[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"},'
                           ' {"full_name_for_network": "Dynacorp"}]'),
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932' '430880c4bc3b3c7ecbe1'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"},'
                        ' {"full_name_for_network": "Dynacorp"}]'},
                        ),

            Paramtest(param_cls=p13n.Pnn,
                      val=('[{"full_name_for_network": "Yoyodyne, Inc.", "short_name_for_network": "Yd"},'
                           ' {"full_name_for_network": "Dynacorp"}]'),
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932' '430880c4bc3b3c7ecbe1'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"},'
                        ' {"full_name_for_network": "Dynacorp"}]'},
                        ),

            Paramtest(param_cls=p13n.Pnn,
                      val='{"full_name_for_network": "Yoyodyne, Inc."}',
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d7601'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}]'},
                        ),
            Paramtest(param_cls=p13n.Pnn,
                      val="\t430e 86d9 77fe 4dce \n\t bbcb 2c50 d23d 7601\n4503825932",
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"}]'},
                        ),
            Paramtest(param_cls=p13n.Pnn,
                      val="430E86D977FE4DCEBBCB2C50D23D7601",
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d7601'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}]'},
                        ),
            Paramtest(param_cls=p13n.Pnn,
                      val="\t430e 86d9 77fe 4dce \n\t bbcb 2c50 d23d 7601\n4503825932430880c4bc3b3c7ecbe1",
                      expect_clean_val=bytes.fromhex('430e86d977fe4dcebbcb2c50d23d76014503825932' '430880c4bc3b3c7ecbe1'),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."}, {"short_name_for_network": "Yd"},'
                        ' {"full_name_for_network": "Dynacorp"}]'},
                        ),
            Paramtest(param_cls=p13n.Pnn,
                      val="430E86D977FE4DCEBBCB2C50D23D7601430880C4BC3B3C7ECBE1",
                      expect_clean_val=bytes.fromhex("430E86D977FE4DCEBBCB2C50D23D7601430880C4BC3B3C7ECBE1"),
                      expect_val={
                        'PNN':
                        '[{"full_name_for_network": "Yoyodyne, Inc."},'
                        ' {"full_name_for_network": "Dynacorp"}]'},
                        ),

            Paramtest(param_cls=p13n.Pnn,
                      val="",
                      expect_clean_val=None,
                      expect_val={ 'PNN': '[]'},
                        ),

            Paramtest(param_cls=p13n.Pnn,
                      val="[]",
                      expect_clean_val=None,
                      expect_val={
                        'PNN': '[]'},
                        ),

            Paramtest(param_cls=p13n.PnnActive, val='active',
                      expect_clean_val=True,
                      expect_val={'PNN-active': 'active'}),
            Paramtest(param_cls=p13n.PnnActive, val='inactive',
                      expect_clean_val=False,
                      expect_val={'PNN-active': 'inactive'}),

            Paramtest(param_cls=p13n.Opl, val= '{ "lai": { "mcc_mnc": "262-01", "lac_min": "0000", "lac_max": "fffe" }, "pnn_record_id": 1 }',
                      expect_clean_val=h2b('62f2100000fffe01'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "262-01", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 1}]'},
                     ),

            Paramtest(param_cls=p13n.Opl,
               val='[{ "lai": { "mcc_mnc": "362-01", "lac_min": "0000", "lac_max": "fffe" }, "pnn_record_id": 1 },'
                   ' { "lai": { "mcc_mnc": "901-70", "lac_min": "0000", "lac_max": "fffe" }, "pnn_record_id": 2 }]',
                      expect_clean_val=h2b('63f2100000fffe01'
                                           '09f1070000fffe02'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "362-01", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 1},'
                                         ' {"lai": {"mcc_mnc": "901-70", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 2}]',
                                 },
                     ),

            Paramtest(param_cls=p13n.Opl, val= "1 262-01",
                      expect_clean_val=h2b('62f2100000fffe01'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "262-01", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 1}]'},
                     ),

            Paramtest(param_cls=p13n.Opl,
                      val="1 362-01\n2 901-70",
                      expect_clean_val=h2b('63f2100000fffe01'
                                           '09f1070000fffe02'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "362-01", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 1},'
                                         ' {"lai": {"mcc_mnc": "901-70", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 2}]',
                                 },
                     ),

            Paramtest(param_cls=p13n.Opl,
                      val="1 362-01 10 20\n2 901-70 0 fffe",
                      expect_clean_val=h2b('63f2100010002001'
                                           '09f1070000fffe02'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "362-01", "lac_min": "0010", "lac_max": "0020"}, "pnn_record_id": 1},'
                                         ' {"lai": {"mcc_mnc": "901-70", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 2}]',
                                 },
                     ),

            Paramtest(param_cls=p13n.Opl,
                      val="1 362-0d 10 20\n2 D01-70 0 fffe",
                      expect_clean_val=h2b('63f2d00010002001'
                                           '0df1070000fffe02'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "362-0d", "lac_min": "0010", "lac_max": "0020"}, "pnn_record_id": 1},'
                                         ' {"lai": {"mcc_mnc": "d01-70", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 2}]',
                                 },
                     ),

            Paramtest(param_cls=p13n.Opl,
                      val='63F210\t0000\tFFFE\t01\n09F107\t2000\t3FFF\t17\n',
                      expect_clean_val=h2b('63f2100000fffe01'
                                           '09f10720003fff17'),
                      expect_val={'OPL': '[{"lai": {"mcc_mnc": "362-01", "lac_min": "0000", "lac_max": "fffe"}, "pnn_record_id": 1},'
                                         ' {"lai": {"mcc_mnc": "901-70", "lac_min": "2000", "lac_max": "3fff"}, "pnn_record_id": 23}]',
                                 },
                     ),

            Paramtest(param_cls=p13n.Opl,
                      val="",
                      expect_clean_val=None,
                      expect_val={ 'OPL': '[]'},
                        ),

            Paramtest(param_cls=p13n.Opl,
                      val="[]",
                      expect_clean_val=None,
                      expect_val={
                        'OPL': '[]'},
                        ),

            Paramtest(param_cls=p13n.OplActive, val='active',
                      expect_clean_val=True,
                      expect_val={'OPL-active': 'active'}),
            Paramtest(param_cls=p13n.OplActive, val='inactive',
                      expect_clean_val=False,
                      expect_val={'OPL-active': 'inactive'}),
        ])

        Paramtest.iff_present_default = False

        for sdkey_cls in (
            # thin out the number of tests, as a compromise between completeness and test runtime
            p13n.SdKeyScp02Kvn20AesDek,
           #p13n.SdKeyScp02Kvn20AesEnc,
           #p13n.SdKeyScp02Kvn20AesMac,
           #p13n.SdKeyScp02Kvn21AesDek,
            p13n.SdKeyScp02Kvn21AesEnc,
           #p13n.SdKeyScp02Kvn21AesMac,
           #p13n.SdKeyScp02Kvn22AesDek,
           #p13n.SdKeyScp02Kvn22AesEnc,
            p13n.SdKeyScp02Kvn22AesMac,
           #p13n.SdKeyScp02KvnffAesDek,
           #p13n.SdKeyScp02KvnffAesEnc,
           #p13n.SdKeyScp02KvnffAesMac,
            p13n.SdKeyScp03Kvn30AesDek,
           #p13n.SdKeyScp03Kvn30AesEnc,
           #p13n.SdKeyScp03Kvn30AesMac,
           #p13n.SdKeyScp03Kvn31AesDek,
            p13n.SdKeyScp03Kvn31AesEnc,
           #p13n.SdKeyScp03Kvn31AesMac,
           #p13n.SdKeyScp03Kvn32AesDek,
           #p13n.SdKeyScp03Kvn32AesEnc,
            p13n.SdKeyScp03Kvn32AesMac,
           #p13n.SdKeyScp80Kvn01AesDek,
           #p13n.SdKeyScp80Kvn01AesEnc,
           #p13n.SdKeyScp80Kvn01AesMac,
            p13n.SdKeyScp80Kvn01DesDek,
           #p13n.SdKeyScp80Kvn01DesEnc,
           #p13n.SdKeyScp80Kvn01DesMac,
           #p13n.SdKeyScp80Kvn02AesDek,
            p13n.SdKeyScp80Kvn02AesEnc,
           #p13n.SdKeyScp80Kvn02AesMac,
           #p13n.SdKeyScp80Kvn02DesDek,
           #p13n.SdKeyScp80Kvn02DesEnc,
            p13n.SdKeyScp80Kvn02DesMac,
           #p13n.SdKeyScp80Kvn03AesDek,
           #p13n.SdKeyScp80Kvn03AesEnc,
           #p13n.SdKeyScp80Kvn03AesMac,
            p13n.SdKeyScp80Kvn03DesDek,
           #p13n.SdKeyScp80Kvn03DesEnc,
           #p13n.SdKeyScp80Kvn03DesMac,
            p13n.SdKeyScp81Kvn40AesDek,
           #p13n.SdKeyScp81Kvn40Tlspsk,
           #p13n.SdKeyScp81Kvn41AesDek,
            p13n.SdKeyScp81Kvn41Tlspsk,
           #p13n.SdKeyScp81Kvn42AesDek,
           #p13n.SdKeyScp81Kvn42Tlspsk,
            ):

            for key_len in sdkey_cls.allow_len:
                val = '0102030405060708091011121314151617181920212223242526272829303132'
                expect_clean_val = (b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16'
                                    b'\x17\x18\x19\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x30\x31\x32')
                expect_val = '0102030405060708091011121314151617181920212223242526272829303132'

                val = val[:key_len*2]
                expect_clean_val = expect_clean_val[:key_len]
                expect_val = val

                param_tests.append(Paramtest(param_cls=sdkey_cls, val=val, expect_clean_val=expect_clean_val, expect_val=expect_val))

                # test bytes input
                val = expect_clean_val
                param_tests.append(Paramtest(param_cls=sdkey_cls, val=val, expect_clean_val=expect_clean_val, expect_val=expect_val))

                # test bytearray input
                val = bytearray(expect_clean_val)
                param_tests.append(Paramtest(param_cls=sdkey_cls, val=val, expect_clean_val=expect_clean_val, expect_val=expect_val))

                # test BytesIO input
                val = io.BytesIO(expect_clean_val)
                param_tests.append(Paramtest(param_cls=sdkey_cls, val=val, expect_clean_val=expect_clean_val, expect_val=expect_val))

                if key_len == 16:
                    # test huge integer input.
                    # needs to start with nonzero.. stupid
                    val = 11020304050607080910111213141516
                    expect_clean_val = (b'\x11\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16')
                    expect_val = '11020304050607080910111213141516'
                    param_tests.append(Paramtest(param_cls=sdkey_cls, val=val, expect_clean_val=expect_clean_val, expect_val=expect_val))

        #Paramtest.iff_present_default = True
        #param_tests = [
        #  ]

        outputs = []

        for upp_fname in upp_fnames:
            test_idx = -1
            try:

                der = resources.read_binary(smdpp_data.upp, upp_fname)

                for t in param_tests:
                    test_idx += 1
                    testlog = []
                    testlog.append(f'{upp_fname} {t.param_cls.__name__}(val={valtypestr(t.val)})')

                    param = None
                    try:
                        param = t.param_cls()
                        param.input_value = t.val
                        param.validate()
                    except ValueError as e:
                        raise ValueError(f'{"\n ".join(testlog)}:\n {e}') from e

                    clean_val = param.value
                    testlog.append(f'clean_val={valtypestr(clean_val)}')
                    if t.expect_clean_val is not None and t.expect_clean_val != clean_val:
                        raise ValueError(f'{"\n ".join(testlog)}: \n expected'
                                         f' expect_clean_val={valtypestr(t.expect_clean_val)}')

                    # on my laptop, deepcopy is about 30% slower than decoding the DER from scratch:
                    # pes = copy.deepcopy(orig_pes)
                    pes = ProfileElementSequence.from_der(der)

                    found = list((t.param_cls.get_value_from_pes(pes) or {}).values())
                    testlog.append(f"previous value: {found}")

                    if t.iff_present and not found:
                        testlog.append("skipping, param not in template.")
                        output = "\nskip: " + "\n  ".join(testlog)
                        outputs.append(output)
                        print(output)
                        continue

                    try:
                        param.apply(pes)
                    except ValueError as e:
                        raise ValueError(f'{"\n ".join(testlog)}\n apply_val(clean_val): {e}') from e

                    changed_der = pes.to_der()

                    pes2 = ProfileElementSequence.from_der(changed_der)

                    read_back_val = t.param_cls.get_value_from_pes(pes2)

                    # compose log string to show the precise type of dict values
                    if isinstance(read_back_val, dict):
                        types = set()
                        for v in read_back_val.values():
                            types.add(f'{type(v).__name__}')

                        read_back_val_type = '{' + ', '.join(types) + '}'
                    else:
                        read_back_val_type = f'{type(read_back_val).__name__}'

                    testlog.append(f'read_back_val={valtypestr(read_back_val)}')

                    if isinstance(read_back_val, dict) and not t.param_cls.get_name() in read_back_val.keys():
                        raise ValueError(f'{"\n ".join(testlog)}: \n expected to find name {t.param_cls.get_name()!r} in read_back_val')

                    expect_val = t.expect_val
                    if not isinstance(expect_val, dict):
                        expect_val = { t.param_cls.get_name(): expect_val }
                    if read_back_val != expect_val:
                        raise ValueError(f'{"\n ".join(testlog)}: \n expected {expect_val=!r}:{type(t.expect_val).__name__}')

                    output = "\nok: " + "\n  ".join(testlog)
                    outputs.append(output)
                    print(output)

            except Exception as e:
                raise RuntimeError(f'Error while testing UPP {upp_fname} {test_idx=}: {e}') from e

        output = '\n'.join(outputs) + '\n'
        xo_name = 'test_configurable_parameters'
        if update_expected_output:
            with resources.path(xo, xo_name) as xo_path:
                with open(xo_path, 'w', encoding='utf-8') as f:
                    f.write(output)
        else:
            xo_str = resources.read_text(xo, xo_name)
            if xo_str != output:
                at = 0
                while at < len(output):
                    if output[at] == xo_str[at]:
                        at += 1
                        continue
                    break

                raise RuntimeError(f'output differs from expected output at position {at}: "{output[at:at+20]}" != "{xo_str[at:at+20]}"')


class TestValidateVal(unittest.TestCase):
    """validate_val() tests for various ConfigurableParameter subclasses."""

    def _ok(self, cls, val, expected=None):
        result = cls.validate_val(val)
        if expected is not None:
            self.assertEqual(result, expected)
        return result

    def _err(self, cls, val):
        with self.assertRaises(ValueError):
            cls.validate_val(val)

    # --- Iccid ---

    def test_iccid_18digits_adds_luhn(self):
        result = self._ok(p13n.Iccid, '998877665544332211')
        self.assertIsInstance(result, str)
        self.assertEqual(len(result), 19)
        self.assertTrue(result.isdecimal())

    def test_iccid_19digits_passthrough(self):
        result = self._ok(p13n.Iccid, '9988776655443322110')
        self.assertIsInstance(result, str)
        self.assertEqual(len(result), 19)

    def test_iccid_too_short(self):
        self._err(p13n.Iccid, '12345678901234567')  # 17 digits

    def test_iccid_too_long(self):
        self._err(p13n.Iccid, '1' * 21)

    def test_iccid_non_digits(self):
        self._err(p13n.Iccid, '99887766554433221X')

    # --- Imsi ---

    def test_imsi_valid_short(self):
        self._ok(p13n.Imsi, '001010', '001010')

    def test_imsi_valid_long(self):
        self._ok(p13n.Imsi, '001010123456789', '001010123456789')

    def test_imsi_too_short(self):
        self._err(p13n.Imsi, '12345')  # 5 digits, min is 6

    def test_imsi_too_long(self):
        self._err(p13n.Imsi, '1' * 16)

    def test_imsi_non_digits(self):
        self._err(p13n.Imsi, '00101A123456789')

    # --- Pin1 ---

    def test_pin1_4digits(self):
        # DecimalHexParam encodes each digit as its ASCII byte, then rpad to 8 bytes with 0xff
        self._ok(p13n.Pin1, '1234', b'1234\xff\xff\xff\xff')

    def test_pin1_8digits(self):
        self._ok(p13n.Pin1, '12345678', b'12345678')

    def test_pin1_too_short(self):
        self._err(p13n.Pin1, '123')

    def test_pin1_too_long(self):
        self._err(p13n.Pin1, '123456789')

    def test_pin1_non_digits(self):
        self._err(p13n.Pin1, '123A')

    # --- Puk1 ---

    def test_puk1_8digits(self):
        self._ok(p13n.Puk1, '12345678', b'12345678')

    def test_puk1_wrong_length(self):
        self._err(p13n.Puk1, '1234567')   # 7 digits
        self._err(p13n.Puk1, '123456789')  # 9 digits

    def test_puk1_non_digits(self):
        self._err(p13n.Puk1, '1234567X')

    # --- K (BinaryParam) ---

    def test_k_valid_hex_str(self):
        self._ok(p13n.K, '000102030405060708090a0b0c0d0e0f',
                 b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f')

    def test_k_valid_bytes(self):
        raw = bytes(range(16))
        self._ok(p13n.K, raw, raw)

    def test_k_wrong_length(self):
        self._err(p13n.K, '00' * 15)  # 15 bytes, allow_len requires 16 or 32

    def test_k_non_hex(self):
        self._err(p13n.K, 'gg' * 16)

    def test_k_odd_hex_digits(self):
        self._err(p13n.K, '0' * 31)   # odd number of hex digits


class TestEnumParam(unittest.TestCase):
    """Tests for the EnumParam machinery, using AlgorithmID as the concrete subclass."""

    # --- validate_val ---

    def test_validate_by_name_exact(self):
        self.assertEqual(p13n.AlgorithmID.validate_val('Milenage'), 1)
        self.assertEqual(p13n.AlgorithmID.validate_val('TUAK'), 2)
        self.assertEqual(p13n.AlgorithmID.validate_val('usim-test'), 3)

    def test_validate_by_int(self):
        self.assertEqual(p13n.AlgorithmID.validate_val(1), 1)
        self.assertEqual(p13n.AlgorithmID.validate_val(2), 2)
        self.assertEqual(p13n.AlgorithmID.validate_val(3), 3)

    def test_validate_fuzzy_case(self):
        self.assertEqual(p13n.AlgorithmID.validate_val('milenage'), 1)
        self.assertEqual(p13n.AlgorithmID.validate_val('MILENAGE'), 1)
        self.assertEqual(p13n.AlgorithmID.validate_val('tuak'), 2)

    def test_validate_fuzzy_hyphen_underscore(self):
        self.assertEqual(p13n.AlgorithmID.validate_val('usim-test'), 3)

    def test_validate_invalid_name(self):
        with self.assertRaises(ValueError):
            p13n.AlgorithmID.validate_val('unknown')

    def test_validate_invalid_int(self):
        with self.assertRaises(ValueError):
            p13n.AlgorithmID.validate_val(99)

    def test_validate_returns_int(self):
        result = p13n.AlgorithmID.validate_val('Milenage')
        self.assertIsInstance(result, int)
        self.assertNotIsInstance(result, enum.Enum)

    # --- map_name_to_val ---

    def test_map_name_exact(self):
        self.assertEqual(p13n.AlgorithmID.map_name_to_val('Milenage'), 1)

    def test_map_name_fuzzy(self):
        self.assertEqual(p13n.AlgorithmID.map_name_to_val('milenage'), 1)
        self.assertEqual(p13n.AlgorithmID.map_name_to_val('usim-test'), 3)

    def test_map_name_strict_raises(self):
        with self.assertRaises(ValueError):
            p13n.AlgorithmID.map_name_to_val('unknown', strict=True)

    def test_map_name_nonstrict_returns_none(self):
        self.assertIsNone(p13n.AlgorithmID.map_name_to_val('unknown', strict=False))

    # --- map_val_to_name ---

    def test_map_val_known(self):
        self.assertEqual(p13n.AlgorithmID.map_val_to_name(1), 'Milenage')
        self.assertEqual(p13n.AlgorithmID.map_val_to_name(2), 'TUAK')
        self.assertEqual(p13n.AlgorithmID.map_val_to_name(3), 'usim-test')

    def test_map_val_unknown_nonstrict(self):
        self.assertIsNone(p13n.AlgorithmID.map_val_to_name(99))

    def test_map_val_unknown_strict(self):
        with self.assertRaises(ValueError):
            p13n.AlgorithmID.map_val_to_name(99, strict=True)

    # --- name_normalize ---

    def test_name_normalize(self):
        self.assertEqual(p13n.AlgorithmID.name_normalize('Milenage'), 'Milenage')
        self.assertEqual(p13n.AlgorithmID.name_normalize('milenage'), 'Milenage')
        self.assertEqual(p13n.AlgorithmID.name_normalize('usimtest'), 'usim-test')
        self.assertEqual(p13n.AlgorithmID.name_normalize('usim_test'), 'usim-test')
        self.assertEqual(p13n.AlgorithmID.name_normalize('USIM Test'), 'usim-test')

    # --- clean_name_str ---

    def test_clean_name_str(self):
        self.assertEqual(p13n.AlgorithmID.clean_name_str('usim-test'), 'usimtest')
        self.assertEqual(p13n.AlgorithmID.clean_name_str('usim_test'), 'usimtest')
        self.assertEqual(p13n.AlgorithmID.clean_name_str('Milenage'), 'milenage')
        self.assertEqual(p13n.AlgorithmID.clean_name_str('foo bar!'), 'foobar')


class TestSmspTpScAddr(unittest.TestCase):
    """SmspTpScAddr edits record 1 of EF.SMSP and keeps the records after it."""

    def test_records_after_the_first_are_kept(self):
        der = resources.read_binary(smdpp_data.upp, 'TS48v5_SAIP2.1A_NoBERTLV.der')
        for nb_rec in (1, 2):
            with self.subTest(nb_rec=nb_rec):
                pes = ProfileElementSequence.from_der(der)
                f_smsp = pes.get_pes_for_type('usim')[0].files['ef-smsp']
                rec_len = f_smsp.rec_len
                tail = bytes(range(rec_len)) * (nb_rec - 1)
                f_smsp.body = f_smsp.body[:rec_len] + tail
                param = p13n.SmspTpScAddr('+1234567')
                param.validate()
                param.apply(pes)
                self.assertEqual(len(f_smsp.body), nb_rec * rec_len)
                self.assertEqual(f_smsp.body[rec_len:], tail)
                self.assertEqual(tuple(p13n.SmspTpScAddr.get_values_from_pes(pes)),
                                 ({'SMSP-TP-SC-ADDR': '+1234567'},))


if __name__ == "__main__":
    if '-u' in sys.argv:
        update_expected_output = True
        sys.argv.remove('-u')
    unittest.main()
