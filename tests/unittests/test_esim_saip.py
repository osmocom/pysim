#!/usr/bin/env python3

# (C) 2023-2024 by Harald Welte <laforge@osmocom.org>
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

import unittest
import logging
import copy
from osmocom.utils import h2b, b2h

from pySim.esim.saip import *
from pySim.esim.saip import personalization
from pySim.global_platform import KeyUsageQualifier
from pprint import pprint as pp


class SaipTest(unittest.TestCase):
    with open('smdpp-data/upp/TS48v2_SAIP2.3_NoBERTLV.der', 'rb') as f:
        per_input = f.read()
    pes = ProfileElementSequence.from_der(per_input)
    expected_pet_list = ['header', 'mf', 'pukCodes', 'pinCodes', 'telecom', 'pinCodes', 'genericFileManagement', 'usim', 'opt-usim', 'pinCodes', 'akaParameter', 'gsm-access', 'df-5gs', 'df-saip','csim', 'opt-csim', 'pinCodes', 'cdmaParameter', 'isim', 'opt-isim', 'pinCodes', 'akaParameter', 'genericFileManagement', 'genericFileManagement', 'securityDomain', 'rfm', 'rfm', 'rfm', 'rfm', 'end']

    def test_reencode_sequence(self):
        """Test that we can decode and re-encode the entire DER encoded UPP."""
        reencoded_der = self.pes.to_der()
        self.assertEqual(reencoded_der, self.per_input)

    def test_reencode_pe(self):
        """Test that we can decode and re-encode reach individual ProfileElement."""
        remainder = self.per_input
        while len(remainder):
            first_tlv, remainder = bertlv_first_segment(remainder)
            pe = ProfileElement.from_der(first_tlv)
            with self.subTest(pe.type):
                reenc_tlv = pe.to_der()
                self.assertEqual(reenc_tlv, first_tlv)


    def test_rfu_pe(self):
        """Test that an rfu PE (PE-Dummy, an empty SEQUENCE without header) decodes and re-encodes."""
        rfu_der = asn1.encode('ProfileElement', ('rfu1', {}))
        pe = ProfileElement.from_der(rfu_der)
        self.assertEqual(pe.type, 'rfu1')
        self.assertEqual(pe.to_der(), rfu_der)
        # within a sequence: insert it before the trailing PE-End
        tlvs = []
        remainder = self.per_input
        while len(remainder):
            first_tlv, remainder = bertlv_first_segment(remainder)
            tlvs.append(first_tlv)
        der = b''.join(tlvs[:-1]) + rfu_der + tlvs[-1]
        pes = ProfileElementSequence.from_der(der)
        self.assertEqual(pes.to_der(), der)

    def test_sd_key_access_and_counter(self):
        """Test that keyAccess and keyCounterValue of a security domain key survive a re-encode."""
        decoded = copy.deepcopy(self.pes.get_pe_for_type('securityDomain').decoded)
        # KVN 0x01: SCP80 keyset, five byte counter
        decoded['keyList'][0]['keyAccess'] = b'\x01'
        decoded['keyList'][0]['keyCounterValue'] = h2b('0000000001')
        der = asn1.encode('ProfileElement', ('securityDomain', decoded))
        pe = ProfileElement.from_der(der)
        self.assertEqual(pe.keys[0].key_access, 1)
        self.assertEqual(pe.keys[0].key_counter_value, 1)
        self.assertEqual(pe.to_der(), der)

    def test_sd_key_counter_len(self):
        """Test that a key counter is encoded with the length of the protocol its KVN is reserved for."""
        key = self.pes.get_pe_for_type('securityDomain').keys[0]
        def counter(kvn: int, value: int = 1) -> str:
            sd_key = SecurityDomainKey(kvn, key.key_identifier, key.key_usage_qualifier, key.key_components,
                                       key_counter_value=value)
            return b2h(sd_key.to_saip_dict()['keyCounterValue'])
        self.assertEqual(counter(0x01), '0000000001') # SCP80
        self.assertEqual(counter(0x20), '0001') # SCP02
        self.assertEqual(counter(0xff), '0001') # SCP02
        self.assertEqual(counter(0x30), '000001') # SCP03
        # KVN 0x70 is not reserved for SCP80, SCP02 or SCP03; 0x1000000 needs more than 3 bytes
        for kvn, value in ((0x70, 1), (0x30, 0x1000000)):
            with self.assertRaises(ValueError):
                counter(kvn, value)
        # a decoded counter of another length re-encodes with the length of its KVN
        decoded = copy.deepcopy(self.pes.get_pe_for_type('securityDomain').decoded)
        decoded['keyList'][3]['keyCounterValue'] = h2b('0001') # KVN 0x02: SCP80
        pe = ProfileElement.from_der(asn1.encode('ProfileElement', ('securityDomain', decoded)))
        self.assertEqual(pe.keys[3].to_saip_dict()['keyCounterValue'], h2b('0000000001'))

    def test_gfm_created_df_is_selected(self):
        """Test that the files after a DF created by a GFM PE are created in that DF."""
        def fcp(fid, fd, **kwargs):
            return ('createFCP', dict(fileDescriptor=h2b(fd), fileID=h2b(fid),
                                      securityAttributesReferenced=b'\x01', **kwargs))
        cmds = [[fcp('7f2f', '7821', pinStatusTemplateDO=h2b('010a')),
                 fcp('5f01', '7821', pinStatusTemplateDO=h2b('010a')),
                 fcp('6f01', '4121', efFileSize=b'\x02'),
                 ('filePath', h2b('7f2f')),
                 fcp('6f02', '4121', efFileSize=b'\x02')]]
        gfm_der = asn1.encode('ProfileElement', ('genericFileManagement', {
            'gfm-header': {'mandated': None, 'identification': 99}, 'fileManagementCMD': cmds}))
        tlvs = []
        remainder = self.per_input
        while len(remainder):
            first_tlv, remainder = bertlv_first_segment(remainder)
            tlvs.append(first_tlv)
        pes = ProfileElementSequence.from_der(b''.join(tlvs[:-1]) + gfm_der + tlvs[-1])
        gfm = pes.pe_list[-2]
        self.assertEqual(sorted(gfm.files.keys()),
                         ['3F00/7F2F', '3F00/7F2F/5F01', '3F00/7F2F/5F01/6F01', '3F00/7F2F/6F02'])
        # an ADF is created at MF level, whatever the current DF
        cmds = [[fcp('7f2f', '7821', pinStatusTemplateDO=h2b('010a')),
                 fcp('7f5f', '7821', dfName=h2b('a000000063504b43532d3135'),
                     pinStatusTemplateDO=h2b('010a')),
                 fcp('5031', '4121', efFileSize=b'\x02'),
                 ('filePath', h2b('7f5f')),
                 fcp('5032', '4121', efFileSize=b'\x02')]]
        gfm_der = asn1.encode('ProfileElement', ('genericFileManagement', {
            'gfm-header': {'mandated': None, 'identification': 99}, 'fileManagementCMD': cmds}))
        pes = ProfileElementSequence.from_der(b''.join(tlvs[:-1]) + gfm_der + tlvs[-1])
        self.assertEqual(sorted(pes.pe_list[-2].files.keys()),
                         ['3F00/7F2F', '3F00/7F5F', '3F00/7F5F/5031', '3F00/7F5F/5032'])

    def test_sequence_helpers(self):
        """Verify that the convenience helpers worked as expected."""
        self.assertEqual([x.type for x in self.pes.pe_list], self.expected_pet_list)
        self.assertEqual(len(self.pes.pes_by_naa), 4)

    def test_personalization(self):
        """Test some of the personalization operations."""
        pes = copy.deepcopy(self.pes)
        params = [personalization.Puk1('01234567'),
                  personalization.Puk2(98765432),
                  personalization.Pin1('1111'),
                  personalization.Pin2(2222),
                  personalization.Adm1('11111111'),
                  personalization.K(h2b('000102030405060708090a0b0c0d0e0f')),
                  personalization.Opc(h2b('101112131415161718191a1b1c1d1e1f'))]
        for p in params:
            p.validate()
            p.apply(pes)
        # TODO: we don't actually test the results here, but we just verify there is no exception
        pes.to_der()

    def test_personalization2(self):
        """Test some of the personalization operations."""
        cls = personalization.SdKeyScp80Kvn01DesEnc
        pes = ProfileElementSequence.from_der(self.per_input)
        prev_val = tuple(cls.get_values_from_pes(pes))
        print(f'{prev_val=}')
        self.assertTrue(prev_val)

        set_val = '42342342342342342342342342342342'
        param = cls(set_val)
        param.validate()
        param.apply(pes)

        get_val1 = tuple(cls.get_values_from_pes(pes))
        print(f'{get_val1=} {set_val=}')
        self.assertEqual(get_val1, ({cls.name: set_val},))

        get_val1b = tuple(cls.get_values_from_pes(pes))
        print(f'{get_val1b=} {set_val=}')
        self.assertEqual(get_val1b, ({cls.name: set_val},))

        der = pes.to_der()

        get_val1c = tuple(cls.get_values_from_pes(pes))
        print(f'{get_val1c=} {set_val=}')
        self.assertEqual(get_val1c, ({cls.name: set_val},))

        # assertTrue to not dump the entire der.
        # Expecting the modified DER to be different. If this assertion fails, then no change has happened in the output
        # DER and the ConfigurableParameter subclass is buggy.
        self.assertTrue(der != self.per_input)

        pes2 = ProfileElementSequence.from_der(der)
        get_val2 = tuple(cls.get_values_from_pes(pes2))
        print(f'{get_val2=} {set_val=}')
        self.assertEqual(get_val2, ({cls.name: set_val},))

    def test_sd_key_personalization_creates_usage_qualifier(self):
        """helper created key qualifier must match"""
        pes = ProfileElementSequence()
        pes.append(ProfileElementHeader())
        pes.append(ProfileElementSD())
        pes.append(ProfileElementEnd())

        cls = personalization.SdKeyScp02Kvn20AesEnc
        cls('00112233445566778899aabbccddeeff').apply(pes)
        key = pes.get_pe_for_type('securityDomain').find_key(0x20, 0x01)
        self.assertEqual(KeyUsageQualifier.build(key.key_usage_qualifier), b'\x18')

        round_trip = ProfileElementSequence.from_der(pes.to_der())
        key = round_trip.get_pe_for_type('securityDomain').find_key(0x20, 0x01)
        self.assertEqual(KeyUsageQualifier.build(key.key_usage_qualifier), b'\x18')

    def test_constructor_encode(self):
        """Test that DER-encoding of PE created by "empty" constructor works without raising exception."""
        for cls in [ProfileElementMF, ProfileElementPuk, ProfileElementPin, ProfileElementTelecom,
                    ProfileElementUSIM, ProfileElementISIM, ProfileElementSD, ProfileElementSSD,
                    ProfileElementOptUSIM, ProfileElementOptISIM, ProfileElementHeader, ProfileElementEnd]:
            with self.subTest(cls.__name__):
                pes = ProfileElementSequence()
                inst = cls()
                pes.append(inst)
                pes.to_der()

        # RFM requires some constructor arguments
        cls = ProfileElementRFM
        with self.subTest(cls.__name__):
                pes = ProfileElementSequence()
                inst = cls(inst_aid=b'\x01\x02', sd_aid=b'\x03\x04', tar_list=[b'\x01\x02\x03'])
                pes.append(inst)
                pes.to_der()

        # AKA requires 'algoConfiguration'
        cls = ProfileElementAKA
        with self.subTest(cls.__name__):
                pes = ProfileElementSequence()
                inst = cls()
                inst.set_milenage(b'\x00'*16, b'\x00'*16)
                pes.append(inst)
                pes.to_der()


    """
    def test_file_descriptor_roundtrip(self):
        " ""Test that to_fileDescriptor and from_fileDescriptor converting lossless and efficient."" "
        for pe_type in ['mf', 'usim', 'telecom']:
            pe = self.pes.get_pe_for_type(pe_type)
            if not pe:
                continue

            for file_name, file_data in pe.decoded.items():
                if not isinstance(file_data, list):
                    continue
                try:
                    file_dict = dict(file_data)
                except (ValueError, TypeError):
                    continue
                if 'fileDescriptor' not in file_dict:
                    continue
                raw_descriptor = file_dict['fileDescriptor']
                print(f"gefundenes file: file_name={file_name} file_data={file_data}")

                with self.subTest(pe_type=pe_type, file_name=file_name):
                    # 1. Instanziere die pySim File-Klasse für diese Datei
                    # (Passe den Import/Aufruf an deine genaue File-Klasse an)
                    file_obj = File(file_name, file_data)
                    print(f"file_obj={file_obj}")
                    from pprint import pprint
                    pprint(vars(file_obj))

                    # 2. Teste to_fileDescriptor
                    descriptor = file_obj.to_fileDescriptor()
                    self.assertIsNotNone(descriptor, f"Descriptor für {file_name} durfte nicht None sein")
                    print(f"regenerierter descriptor: descriptor={descriptor}")

                    # 3. Teste from_fileDescriptor (Roundtrip-Check)
                    # Wir erstellen ein neues, leeres File-Objekt und füttern es mit dem gerade generierten Descriptor
                    new_file_obj = File(file_name, [])
                    new_file_obj.from_fileDescriptor(descriptor)

                    # Überprüfe, ob die wichtigsten Eigenschaften identisch rekonstruiert wurden
                    # (Passe die Attribute an, je nachdem was deine Klasse intern speichert, z.B. file_id, size, etc.)
                    if hasattr(file_obj, 'file_id'):
                        self.assertEqual(new_file_obj.file_id, file_obj.file_id)
                    if hasattr(file_obj, 'size'):
                        self.assertEqual(new_file_obj.size, file_obj.size)

            break
    """


    def test_gfm_pe2files_files2pe(self):
        """Test that pe2files work and also files2pe produces the same profile element content."""
        self.maxDiff = None
        gfm_elements = [pe for pe in self.pes.pe_list if pe.type == 'genericFileManagement']
        self.assertTrue(len(gfm_elements) > 0)
        for gdm in gfm_elements:
            gfm = gfm_elements[0]
            self.assertIsNotNone(gfm)
            orig_decoded = copy.deepcopy(gfm.decoded)
            gfm.files2pe()
            print("Original:");
            pp(orig_decoded, indent=2, sort_dicts=False)
            print("Reencoded:");
            pp(gfm.decoded, indent=2, sort_dicts=False)

            #self.assertEqual(orig_decoded, gfm.decoded)
            orig_cmds = orig_decoded['fileManagementCMD']
            new_cmds = gfm.decoded['fileManagementCMD']
            self.assertEqual(len(orig_cmds), len(new_cmds))
            for b, (orig_block, new_block) in enumerate(zip(orig_cmds, new_cmds)):
                self.assertEqual(len(orig_block), len(new_block))
                for c, (orig_cmd, new_cmd) in enumerate(zip(orig_block, new_block)):
                    with self.subTest(cmd_index=b, cmd=c):
                        self.assertEqual(orig_cmd, new_cmd)


class FileContentTest(unittest.TestCase):
    def _assert_roundtrip(self, f: File, expected_tuples: List[Tuple]):
        """Helper to verify both the encoded tuples and lossless decoding back to body."""
        orig_body = f.body
        tuples = f.file_content_to_tuples(optimize=True)
        print("tuples: ", tuples)
        print("expected: ", expected_tuples)
        self.assertEqual(tuples, expected_tuples)
        reconstructed = f.file_content_from_tuples([('fileDescriptor', {})] + tuples)
        print("body: ", reconstructed)
        print("expected: ", orig_body)
        self.assertEqual(reconstructed, orig_body)

    def test_fill_file_offset_fits_uint16(self):
        # fillFileOffset is a UInt16 (SAIP 8.3.2): a longer gap takes several steps
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'TR', None, 70000, 5, None, None)
        body = bytearray(b'\xff' * 70000)
        body[66000] = 0x00
        f = File('test', [('fileDescriptor', {})], template)
        f.body = bytes(body)
        tuples = f.file_content_to_tuples(optimize=True)
        offsets = [v for k, v in tuples if k == 'fillFileOffset']
        self.assertEqual(offsets, [0xffff, 66000 - 0xffff])
        self.assertEqual(f.file_content_from_tuples(tuples), bytes(body))

    def test_compression_decompression(self):
        # Test compression algorithm with out default value
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'LF', 2, 38, 5)
        test_tuples = [
            ('fileDescriptor', {}),
            ('fillFileContent', b'12345678'), # overwrite default value with some pattern
            ('fillFileOffset', 30),
            ('fillFileContent', b'\xff' * 38), # overwrite record with 0xff
        ]
        expect_body = bytearray(b'12345678' + b'\xff' * (30 + 38))
        expect_tuples = [
            ('fillFileContent', b'12345678'), # overwrite default value with some pattern
        ]
        f = File('test', test_tuples, template)
        self.assertEqual(f.body, expect_body)
        self._assert_roundtrip(f, expect_tuples)

    def test_compression_decompression_default(self):
        # Test compression algorithm with default value
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'LF', 3, 38, 5, default_val = 'fdfeff...', repeat = True)
        test_tuples = [
            ('fileDescriptor', {}),
            ('fillFileContent', b'12345678'), # overwrite default value with some pattern
            ('fillFileOffset', 30 + 38),    # no not overwrite default value
            ('fillFileContent', b'\xff' * 38), # overwrite record with 0xff
        ]
        expect_body = bytearray(b'12345678' + b'\xff' * 30 + b'\xfd\xfe' + b'\xff' * (36 + 38))
        expect_tuples = [
            ('fillFileContent', b'12345678'), # overwrite default value with some pattern
            ('fillFileOffset', 30 + 38),    # no not overwrite default value
            ('fillFileContent', b'\xff' * 2), # overwrite only part of the record with 0xff that differs
        ]
        f = File('test', test_tuples, template)
        self.assertEqual(f.body, expect_body)
        self._assert_roundtrip(f, expect_tuples)

    def test_compression_full_match_and_no_match(self):
        """Test 100% match (empty tuple list) and 0% match (single fillFileContent)."""
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'TR', None, 16, 5)
        f = File('test', [('fileDescriptor', {})], template)
        # 100% match with default 0xff -> empty tuples
        f.body = b'\xff' * 16
        self._assert_roundtrip(f, [])
        # 0% match -> single fillFileContent without offset
        f.body = b'\xee' * 16
        self._assert_roundtrip(f, [('fillFileContent', b'\xee' * 16)])

    def test_compression_leading_and_middle_offsets(self):
        """Test data only in the middle or at the end of an erased file."""
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'TR', None, 32, 5)
        f = File('test', [('fileDescriptor', {})], template)
        # Data in the middle (offset 10, len 4)
        f.body = b'\xff' * 10 + b'\xaa\xbb\xcc\xdd' + b'\xff' * 18
        self._assert_roundtrip(f, [
            ('fillFileOffset', 10),
            ('fillFileContent', b'\xaa\xbb\xcc\xdd'),
        ])
        # Two blocks where second offset equals first block's end position (cur == offset)
        f.body = b'\x11' * 6 + b'\xff' * 6 + b'\x22' * 4 + b'\xff' * 16
        self._assert_roundtrip(f, [
            ('fillFileContent', b'\x11' * 6),
            ('fillFileOffset', 6),
            ('fillFileContent', b'\x22' * 4),
        ])

    def test_compression_gap_merging_threshold(self):
        """Test that gaps < 6 bytes are merged into one block, while gaps >= 6 bytes stay split."""
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'TR', None, 32, 5)
        f = File('test', [('fileDescriptor', {})], template)
        # Gap of 5 bytes (< 6): must merge into a single fillFileContent
        f.body = b'\xaa\xaa' + b'\xff' * 5 + b'\xbb\xbb' + b'\xff' * 23
        self._assert_roundtrip(f, [
            ('fillFileContent', b'\xaa\xaa' + b'\xff' * 5 + b'\xbb\xbb'),
        ])
        # Three blocks separated by small gaps (< 6): must all merge into one
        f.body = b'\xaa' + b'\xff' * 2 + b'\xbb' + b'\xff' * 4 + b'\xcc' + b'\xff' * 23
        self._assert_roundtrip(f, [
            ('fillFileContent', b'\xaa\xff\xff\xbb\xff\xff\xff\xff\xcc'),
        ])
        # Gap of exactly 6 bytes (>= 6): must remain two separate blocks with fillFileOffset
        f.body = b'\xaa\xaa' + b'\xff' * 6 + b'\xbb\xbb' + b'\xff' * 22
        self._assert_roundtrip(f, [
            ('fillFileContent', b'\xaa\xaa'),
            ('fillFileOffset', 6),
            ('fillFileContent', b'\xbb\xbb'),
        ])

    def test_compression_fcp_fill_and_repeat_pattern(self):
        """Test compression when fillPattern or repeatPattern is set on the file descriptor."""
        print("test")
        # fillPattern (0x00 padded with 0xff)
        f_fill = File('test', [('fileDescriptor', {
            'fileDescriptor': h2b('4121'),
            'efFileSize': b'\x0a',
            'proprietaryEFInfo': {'fillPattern': b'\x00\xff'},
        })])
        self.assertEqual(f_fill.body, b'\x00' + b'\xff' * 9)
        self.assertEqual(f_fill.file_content_to_tuples(optimize=True), [])
        # Modify bytes at offset 8 -> only those 2 bytes are encoded.
        f_fill.body = b'\x00' + b'\xff' * 7 + b'\x55\x66'
        self.assertEqual(f_fill.file_content_to_tuples(optimize=True), [
            ('fillFileOffset', 8),
            ('fillFileContent', b'\x55\x66'),
        ])
        # repeatPattern (0x1234 repeated)
        f_rep = File('test', [('fileDescriptor', {
            'fileDescriptor': h2b('4121'),
            'efFileSize': b'\x08',
            'proprietaryEFInfo': {'repeatPattern': b'\x12\x34'},
        })])
        self.assertEqual(f_rep.body, b'\x12\x34\x12\x34\x12\x34\x12\x34')
        self.assertEqual(f_rep.file_content_to_tuples(optimize=True), [])
        # Modify bytes at offset 2 -> only those 2 bytes are encoded.
        f_rep.body = b'\x12\x34\x99\x99\x12\x34\x12\x34'
        self.assertEqual(f_rep.file_content_to_tuples(optimize=True), [
            ('fillFileOffset', 2),
            ('fillFileContent', b'\x99\x99'),
        ])

    def test_compression_disabled_and_non_working_ef(self):
        """Test optimize=False (no compression) and non-working EFs (DF/ADF)."""
        template = templates.FileTemplate(0x6f99, 'EF.TEST', 'TR', None, 8, 5)
        f = File('test', [('fileDescriptor', {})], template)
        f.body = b'\xaa' + b'\xff' * 7
        self.assertEqual(f.file_content_to_tuples(optimize=False), [
            ('fillFileContent', b'\xaa' + b'\xff' * 7),
        ])
        # A DF results in an empty list of tuples.
        df = File('df-test', None)
        df.file_type = 'DF'
        self.assertEqual(df.file_content_to_tuples(optimize=True), [])

class EfDirTest(unittest.TestCase):
    def setUp(self):
        self.pes = ProfileElementSequence()
        hdr = ProfileElementHeader(iccid='01234567890123456789', profile_type='Osmocom Test Profile')
        self.pes.append(hdr)
        mf = ProfileElementMF(pe_sequence = self.pes)
        mf.create_file('mf')
        self.pes.append(mf)

    def _add_usim(self, df_name):
        """Helper to create USIM-PE."""
        usim = ProfileElementUSIM(pe_sequence = self.pes)
        adf_usim = usim.create_file('adf-usim')
        adf_usim.fid = 0x7fd0
        adf_usim.df_name = bytes.fromhex(df_name)
        usim.files2pe()
        self.pes.append(usim)

    def test_add_adf(self):
        """Test if EF-DIR is created and AID is added when USIM is appended."""
        self._add_usim('A0000000871002FFFFFFFF8907090000')
        mf = self.pes.get_pe_for_type('mf')
        ef_dir_tuples = mf.decoded['ef-dir']
        fill_contents = [val for key, val in ef_dir_tuples if key == 'fillFileContent']
        self.assertGreater(len(fill_contents), 0, "Failed to automatically add AID to EF-DIR.")
        expected_content = bytes.fromhex('61194f10a0000000871002ffffffff890709000050055573696d31')
        self.assertEqual(fill_contents[0], expected_content)

    def test_remove_adf(self):
        """Test if record in EF-DIR is removed whten USIM is removed."""
        self._add_usim('A0000000871002FFFFFFFF8907090000')
        self.pes.remove_naas_of_type(NaaUsim);
        mf = self.pes.get_pe_for_type('mf')
        ef_dir_tuples = mf.decoded['ef-dir']
        fill_contents = [val for key, val in ef_dir_tuples if key == 'fillFileContent']
        self.assertEqual(len(fill_contents), 0, "Failed to automatically remove AID from EF-DIR.")

    def test_add_record(self):
        """Test if EF-DIR record number is increased, when USIM is added, but not record is available."""
        self._add_usim('A0000000871002FFFFFFFF8907090001')
        self._add_usim('A0000000871002FFFFFFFF8907090002')
        self._add_usim('A0000000871002FFFFFFFF8907090003')
        mf = self.pes.get_pe_for_type('mf')
        ef_dir_file = mf.files['ef-dir']
        self.assertEqual(ef_dir_file.nb_rec, 3, "Expected number of records are not in EF-DIR.")

    def test_resize_record(self):
        """Test if EF-DIR record number is increased, when USIM is added, but not record is available."""
        mf = self.pes.get_pe_for_type('mf')
        mf.create_file('ef-dir')
        ef_dir = mf.files['ef-dir']
        ef_dir.rec_len = 16
        ef_dir.nb_rec = 2
        ef_dir.body = b'\xff' * ef_dir.rec_len * ef_dir.nb_rec
        self._add_usim('A0000000871002FFFFFFFF8907090001')
        ef_dir_file = mf.files['ef-dir']
        self.assertGreater(ef_dir_file.rec_len, 16, "Record length of EF-DIR did not increase.")


class LinkPathTest(unittest.TestCase):
    def _create_pes(self, use_gfm = False, link_path = None):
        self.maxDiff = None
        self.pes = ProfileElementSequence()
        hdr = ProfileElementHeader(iccid='01234567890123456789', profile_type='Osmocom Test Profile')
        self.pes.append(hdr)
        mf = ProfileElementMF(pe_sequence = self.pes)
        mf.create_file('mf')
        self.pes.append(mf)
        telecom = ProfileElementTelecom(pe_sequence = self.pes)
        telecom.create_file('df-telecom')
        telecom.files2pe()
        self.pes.append(telecom)

    def _add_gfm(self, link_path = None):
        gfm_decoded = OrderedDict([
            ('gfm-header', OrderedDict([('mandated', None), ('identification', 10)])),
            ('fileManagementCMD', [[
                ('filePath', b'\x7f\x10'),
                ('createFCP', OrderedDict([
                    ('fileDescriptor', b'\x38\x21'), # 0x38 = DF
                    ('pinStatusTemplateDO', None),
                    ('fileID', b'\x5f\x3a'), # 5f3a = DF.PHONEBOOK
                    ('lcsi', b'\x05'),
                ]))
            ]])
        ])
        if link_path is not None:
            gfm_decoded['fileManagementCMD'][0][1][1]['linkPath'] = link_path
        self.gfm = ProfileElementGFM(decoded=gfm_decoded, pe_sequence=self.pes)
        self.pes.append(self.gfm)
        self.gfm.pe2files()
        self.orig_decoded = copy.deepcopy(self.gfm.decoded)
        self.gfm.files2pe()

    def _add_optcsim(self, link_path = None):
        csim_decoded = OrderedDict([
            ('csim-header', {'identification': None, 'mandated': None}),
            ('templateID', str(oid.ADF_CSIM_by_default)),
            ('adf-csim', []),
        ])
        csim = ProfileElementCSIM(decoded=csim_decoded, pe_sequence=self.pes)
        self.pes.append(csim)
        csim.pe2files()
        optcsim_decoded = OrderedDict([
            ('optcsim-header', OrderedDict([('mandated', None), ('identification', 16)])),
            ('templateID', str(oid.ADF_CSIMopt_not_by_default)),
            ('ef-sms', [
                ('fileDescriptor', OrderedDict([
                    ('fileDescriptor', b'\x42\x21\x00\xc0'),
                    ('securityAttributesReferenced', b'\x6f\x06\x06'),
                    ('shortEFID', b''),
                    ('linkPath', b'\x7f\xd0\x6f\x3c'),
                    ('lcsi', b'\x05'),
                ]))
            ]),
        ])
        if link_path is not None:
            optcsim_decoded['ef-sms'][0][1]['linkPath'] = link_path
        self.optcsim = ProfileElementOptCSIM(decoded=optcsim_decoded, pe_sequence=self.pes)
        self.pes.append(self.optcsim)
        self.optcsim.pe2files()
        self.orig_decoded = copy.deepcopy(self.optcsim.decoded)
        self.optcsim.files2pe()

    def test_link_path_transcoding_gfm(self):
        """Test that pe2files and files2pe preserve linkPath in genericFileManagement."""
        self._create_pes()
        self._add_gfm(b'\x7f\x10\x5f\x3a') # 7f10 = DF.TELECOM / 5f3a = DF.PHONEBOOK
        self.assertEqual(self.orig_decoded, self.gfm.decoded)

    def test_link_path_transcoding_optcsim(self):
        """Test that pe2files and files2pe preserve linkPath in genericFileManagement."""
        self._create_pes()
        self._add_optcsim(b'\x7f\xd0\x6f\x3c') # 7f10 = DF.TELECOM / 6f3c = EF.SMS
        self.assertEqual(self.orig_decoded, self.optcsim.decoded)

    def test_dflink_in_service(self):
        """Test that an exsiting DF with linkPath will cause dfLink tag to exist in ServicesList."""
        self._create_pes()
        self._add_gfm(b'\x7f\x10\x5f\x3a') # 7f10 = DF.TELECOM / 5f3a = DF.PHONEBOOK
        self.pes.rebuild_mandatory_services()
        hdr_pe = self.pes.get_pe_for_type('header')
        services = hdr_pe.decoded['eUICC-Mandatory-services']
        self.assertIn('dfLink', services)

    def test_dflink_not_in_service(self):
        """Test that a non exsiting DF with linkPath will cause dfLink tag to not exist in ServicesList."""
        self._create_pes()
        self._add_gfm()
        self.pes.rebuild_mandatory_services()
        hdr_pe = self.pes.get_pe_for_type('header')
        services = hdr_pe.decoded['eUICC-Mandatory-services']
        self.assertNotIn('dfLink', services)


class VersionSubstitutionTest(unittest.TestCase):
    def _create_pes(self, saip_version = None):
        self.maxDiff = None
        self.pes = ProfileElementSequence()
        self.hdr = ProfileElementHeader(ver_major=3, ver_minor=3, ver_patch=1,
                                        iccid='01234567890123456789', profile_type='Osmocom Test Profile')
        self.pes.append(self.hdr)
        mf = ProfileElementMF(pe_sequence = self.pes)
        template = templates.ProfileTemplateRegistry.get_by_oid(mf.templateID)
        mf_file = File('mf', None, template.files_by_pename['mf'])
        mf_file.pstdo = b'\x90\x00'
        mf.add_file(mf_file)
        self.pes.append(mf)
        self.usim = ProfileElementUSIM(pe_sequence = self.pes)
        adf_usim = self.usim.create_file('adf-usim', 0x7fd0)
        adf_usim.df_name = h2b('a0000000871002ffffffff8907090000')
        adf_usim.pstdo = b'\x90\x00'
        self.pes.append(self.usim)
        self.df_5gs = ProfileElementDf5GS(pe_sequence = self.pes)
        ef_df5gs = self.df_5gs.create_file('df-df-5gs')
        ef_df5gs.pstdo = b'\x90\x00'
        ef_suci = self.df_5gs.create_file('ef-suci-calc-info')
        ef_suci.body = b'\xff' * 44
        ef_tn3gppsnn = self.df_5gs.create_file('ef-tn3gppsnn')
        self.pes.append(self.df_5gs)
        if saip_version is not None:
            self.hdr.saip_version = saip_version
        self.pes.convert_unsupported_to_gfm()
        self.pes.rebuild_mandatory_services()
        self.pes.rebuild_mandatory_gfstelist()
        encoded = self.pes.to_der()
        print("decoded: ", self.df_5gs.decoded)

    def test_substitution_file_supported(self):
        """Test that all files are supported by the template, there must be no substitution via GFM."""
        self._create_pes('3.1')
        self.assertTrue('df-df-5gs' in self.df_5gs.decoded)
        self.assertTrue('ef-suci-calc-info' in self.df_5gs.decoded)
        self.assertTrue('ef-tn3gppsnn' in self.df_5gs.decoded)
        # Assert that no file has moved to GFM
        self.assertTrue(self.pes.get_pe_for_type('genericFileManagement') is None)

    def test_substitution_file_unsupported_file(self):
        """Test that a file that is not supported by the template of a given version, is substitued via GFM."""
        self._create_pes('2.3.1')
        self.assertTrue('df-df-5gs' in self.df_5gs.decoded)
        self.assertTrue('ef-suci-calc-info' in self.df_5gs.decoded)
        # Assert that ef-tn3gppsnn has moved to GFM
        self.assertTrue('ef-tn3gppsnn' not in self.df_5gs.decoded)
        gfm = self.pes.get_pe_for_type('genericFileManagement')
        cmds = gfm.decoded['fileManagementCMD'][0]
        self.assertTrue(any(k == 'createFCP' and v.get('fileID') == b'\x4f\x0c' for k, v in cmds))

        print("gfm: ", gfm.decoded)

    def test_substitution_file_unsupported_pe(self):
        """Test that the profile element that is not supported by a given version at all, is substitued via GFM."""
        self._create_pes('2.1')
        # Assert that all files moved to GFMa
        self.assertTrue(self.df_5gs not in self.pes.pe_list)
        gfm = self.pes.get_pe_for_type('genericFileManagement')
        cmds = gfm.decoded['fileManagementCMD'][0]
        self.assertTrue(any(k == 'createFCP' and v.get('fileID') == b'\x6f\xc0' for k, v in cmds))
        self.assertTrue(any(k == 'createFCP' and v.get('fileID') == b'\x4f\x07' for k, v in cmds))
        self.assertTrue(any(k == 'createFCP' and v.get('fileID') == b'\x4f\x0c' for k, v in cmds))

    def test_substitution_version_change(self):
        """Test that the version has changed in the profile."""
        self._create_pes('3.1')
        self.assertEqual(self.hdr.decoded['major-version'], 3)
        self.assertEqual(self.hdr.decoded['minor-version'], 1)

    def test_encode_file_size_v20(self):
        """Test that the efFileSize uses two bytes for version 2.0, even if size is < 256."""
        self._create_pes('2.0')
        imsi = self.usim.create_file('ef-imsi')
        fd = imsi.to_fileDescriptor()
        self.assertEqual(len(fd['efFileSize']), 2)

    def test_encode_file_size_v21(self):
        """Test that the efFileSize uses one byte for version > 2.0, if size is < 256."""
        self._create_pes('2.1')
        imsi = self.usim.create_file('ef-imsi')
        fd = imsi.to_fileDescriptor()
        self.assertEqual(len(fd['efFileSize']), 1)

    def test_proprietary_ef_info_default_pattern_v22(self):
        """Test that the template's fillPattern is specified in proprietaryEFInfo for version < 2.3."""
        self._create_pes('2.2')
        # EF.Keys has template default_val='07FF...FF' (33 Bytes) and high_update=True
        f_keys = self.usim.create_file('ef-keys')
        fd = f_keys.to_fileDescriptor()
        assert 'proprietaryEFInfo' in fd
        assert fd['proprietaryEFInfo']['fillPattern'] == b'\x07' + b'\xff' * 32
        assert 'repeatPattern' not in fd['proprietaryEFInfo']

    def test_proprietary_ef_info_default_pattern_v23(self):
        """Test that the template's fillPattern is not specified in proprietaryEFInfo for version >= 2.3."""
        self._create_pes('2.3')
        # EF.Keys has template default_val='07FF...FF' (33 Bytes) and high_update=True
        f_keys = self.usim.create_file('ef-keys')
        fd = f_keys.to_fileDescriptor()
        assert 'proprietaryEFInfo' in fd
        assert 'fillPattern' not in fd['proprietaryEFInfo']
        assert 'repeatPattern' not in fd['proprietaryEFInfo']

    def test_sd_supported_params_v21(self):
        """Test that the unsupported SD parameters are removed for version < 2.2."""
        self._create_pes('2.1')
        sd = ProfileElementSD(pe_sequence = self.pes)
        sd.decoded['openPersoData'] = b'\x01\x02'
        sd.decoded['catTpParameters'] = b'\x03\x04'
        self.pes.append(sd)
        sd._pre_encode()
        # They are removed, because not supported.
        self.assertNotIn('openPersoData', sd.decoded)
        self.assertNotIn('catTpParameters', sd.decoded)

    def test_sd_supported_params_v22(self):
        """Test that the unsupported SD parameters are not removed for version >= 2.2."""
        self._create_pes('2.2')
        sd = ProfileElementSD(pe_sequence = self.pes)
        sd.decoded['openPersoData'] = b'\x01\x02'
        sd.decoded['catTpParameters'] = b'\x03\x04'
        self.pes.append(sd)
        sd._pre_encode()
        # They are not removed, because supported.
        self.assertEqual(sd.decoded['openPersoData'], b'\x01\x02')
        self.assertEqual(sd.decoded['catTpParameters'], b'\x03\x04')

    def test_aka_res_size_v21_vs_v22(self):
        """Test if unsupported algorithmOptions is rejected for version <= 2.1."""
        def make_aka(version, algo_opts):
            self._create_pes(version)
            aka = ProfileElementAKA(pe_sequence = self.pes)
            aka.decoded['algoConfiguration'] = ('algoParameter', {
                'algorithmID': 3,
                'algorithmOptions': algo_opts,
                'key': b'\x00' * 16,
                'opc': b'\x00' * 16,
            })
            self.pes.append(aka)
            return aka
        # 1. SAIP 2.1 + 32-Bit RES (0x01) -> ValueError
        aka_v21_32 = make_aka('2.1', b'\x01')
        with self.assertRaises(ValueError):
            aka_v21_32._pre_encode()

        # 2. SAIP 2.1 + 64-Bit RES (0x02) -> ValueError
        aka_v21_64 = make_aka('2.1', b'\x02')
        with self.assertRaises(ValueError):
            aka_v21_64._pre_encode()

        # 3. SAIP 2.1 + 128-Bit RES (0x00) -> no ValueError
        aka_v21_128 = make_aka('2.1', b'\x00')
        aka_v21_128._pre_encode()

        # 4. SAIP 2.2 + 32-Bit RES (0x01) -> no ValueError
        aka_v22_32 = make_aka('2.2', b'\x01')
        aka_v22_32._pre_encode()

    def test_template_oid(self):
        """Test that the best template OID for the saip_version is selected."""
        cases = [
            ('2.1', oid.ADF_USIMopt_not_by_default),
            ('3.1', oid.ADF_USIMopt_not_by_default_v2),
            ('3.3.1', oid.ADF_USIMopt_not_by_default_v3),
        ]
        for version, expected_oid in cases:
            with self.subTest(version=version):
                self._create_pes(version)
                opt_usim = ProfileElementOptUSIM(pe_sequence = self.pes)
                self.assertEqual(str(expected_oid), opt_usim.decoded['templateID'])
        with self.subTest(version='default'):
            opt_usim = ProfileElementOptUSIM()
            self.assertEqual(str(oid.ADF_USIMopt_not_by_default_v2), opt_usim.decoded['templateID'])

class PeAddTest(unittest.TestCase):
    def test_pe_for_path_mf(self):
        """Test that standalone PEs are inserts between header and end."""
        cases = [
            (Path(['MF']), 'mf'),
            (Path(['MF', 'DF.CD']), 'cd'),
            (Path(['MF', 'DF.TELECOM']), 'telecom'),
            (Path(['MF', 'ADF.USIM']), 'usim'),
            (Path(['MF', 'ADF.ISIM']), 'isim'),
            (Path(['MF', 'ADF.CSIM']), 'csim'),
        ]
        for path, expected_type in cases:
            with self.subTest(path=str(path)):
                pes = ProfileElementSequence()
                pes.add_hdr_and_end()
                pes.pe_for_path(path)
                self.assertEqual([pe.type for pe in pes.pe_list], ['header', expected_type, 'end'])

    def test_pe_for_path_ordering(self):
        """Test ordering and parent dependencies for pe_for_path."""
        pes = ProfileElementSequence()
        pes.add_hdr_and_end()
        pes.pe_for_path(Path(['MF', 'ADF.USIM']))
        pes.pe_for_path(Path(['MF', 'ADF.USIM', 'EF.MSISDN'])) # 'opt-usim'
        pes.pe_for_path(Path(['MF', 'ADF.USIM', 'EF.Custom'])) # GFM after 'opt-usim'
        pes.pe_for_path(Path(['MF', 'ADF.USIM', 'EF.Custom2'])) # reuse GFM
        pes.pe_for_path(Path(['MF', 'DF.TELECOM']))
        pes.pe_for_path(Path(['MF', 'DF.CD']))
        pes.pe_for_path(Path(['MF']))
        pes.pe_for_path(Path(['MF', 'EF.Custom'])) # GFM before 'end'
        self.assertEqual([pe.type for pe in pes.pe_list], [
            'header',
            'mf',
            'genericFileManagement',
            'cd',
            'telecom',
            'usim',
            'opt-usim',
            'genericFileManagement',
            'end',
        ])

    def test_pe_for_path_dependencies(self):
        """Test parent dependencies for pe_for_path."""
        error_paths = [
            Path(['MF', 'EF.Custom']), # GFM under MF without 'mf'
            Path(['MF', 'DF.TELECOM', 'EF.Custom']), # GFM under DF.TELECOM without 'telecom'
            Path(['MF', 'DF.CD', 'EF.Custom']), # GFM under DF.CD without 'cd'
            Path(['MF', 'ADF.USIM', 'EF.MSISDN']), # 'opt-usim' without 'usim'
            Path(['MF', 'ADF.USIM', 'EF.Custom']), # GFM under ADF.USIM without 'usim'
            Path(['MF', 'ADF.ISIM', 'EF.SMS']), # 'opt-isim' without 'isim'
        ]
        for path in error_paths:
            with self.subTest(path=str(path)):
                pes = ProfileElementSequence()
                pes.add_hdr_and_end()
                with self.assertRaises(ValueError):
                    pes.pe_for_path(path)


class OidTest(unittest.TestCase):
    def test_cmp(self):
        self.assertTrue(oid.OID('1.0') > oid.OID('0.9'))
        self.assertTrue(oid.OID('1.0') == oid.OID('1.0'))
        self.assertTrue(oid.OID('1.0.1') > oid.OID('1.0'))
        self.assertTrue(oid.OID('1.0.2') > oid.OID('1.0.1'))

class NonMatchTest(unittest.TestCase):
    def test_nonmatch(self):
        # non-matches before, in between and after matches
        match_list = [Match(a=10, b=10, size=5), Match(a=20, b=20, size=4)]
        nm_list = NonMatch.from_matchlist(match_list, 26)
        self.assertEqual(nm_list, [NonMatch(a=0, b=0, size=10), NonMatch(a=15, b=15, size=5),
                                   NonMatch(a=24, b=24, size=2)])

    def test_nonmatch_beg(self):
        # single match at beginning
        match_list = [Match(a=0, b=0, size=5)]
        nm_list = NonMatch.from_matchlist(match_list, 20)
        self.assertEqual(nm_list, [NonMatch(a=5, b=5, size=15)])

    def test_nonmatch_end(self):
        # single match at end
        match_list = [Match(a=19, b=19, size=5)]
        nm_list = NonMatch.from_matchlist(match_list, 24)
        self.assertEqual(nm_list, [NonMatch(a=0, b=0, size=19)])

    def test_nonmatch_none(self):
        # no match at all
        match_list = []
        nm_list = NonMatch.from_matchlist(match_list, 24)
        self.assertEqual(nm_list, [NonMatch(a=0, b=0, size=24)])


class ProfileElementSDTest(unittest.TestCase):
    @staticmethod
    def _get_utasp(pe: ProfileElementSD) -> bytes:
        return pe.decoded['instance']['applicationParameters']['uiccToolkitApplicationSpecificParametersField']

    def test_utasp_default(self):
        pe = ProfileElementSD()
        self.assertEqual(self._get_utasp(pe), h2b('0100000100000002011203B2010000'))
        pe = ProfileElementSSD()
        self.assertEqual(self._get_utasp(pe), h2b('01000001000000020112036C756500'))

    def test_utasp_none(self):
        pe = ProfileElementSD(tar_list=[], msl=None)
        self.assertEqual(self._get_utasp(pe), h2b('01000001000000000000'))

    def test_utasp_multi(self):
        pe = ProfileElementSD(tar_list=[h2b('112233'), h2b('445566')], msl=0x16)
        self.assertEqual(self._get_utasp(pe), h2b('010000010000000201160611223344556600'))

    def test_privileges_default(self):
        pe = ProfileElementSD()
        self.assertEqual(pe.decoded['instance']['applicationPrivileges'], h2b('82FC80'))
        pe = ProfileElementSSD()
        self.assertEqual(pe.decoded['instance']['applicationPrivileges'], h2b('808000'))

    def test_privileges_transcode(self):
        pe = ProfileElementSD()
        privi = h2b('555550')
        pe.decoded['instance']['applicationPrivileges'] = privi
        pe._post_decode()
        pe.decoded['instance']['applicationPrivileges'] = None
        pe._pre_encode()
        self.assertEqual(pe.decoded['instance']['applicationPrivileges'], privi)

    def test_privileges_single_octet(self):
        pe = ProfileElementSD()
        privi = h2b('808000')
        pe.decoded['instance']['applicationPrivileges'] = privi
        pe._post_decode()
        self.assertEqual(pe.get_privilege('trusted_path'), True)
        pe.set_privilege('trusted_path', False)
        self.assertEqual(pe.decoded['instance']['applicationPrivileges'], privi[:1])



if __name__ == "__main__":
	unittest.main()
