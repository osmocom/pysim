"""Implementation of Personalization of eSIM profiles in SimAlliance/TCA Interoperable Profile."""

# (C) 2023-2024 by Harald Welte <laforge@osmocom.org>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import abc
import enum
import io
import re
import json
from typing import List, Tuple, Generator, Optional

from construct.core import StreamError
from osmocom.tlv import camel_to_snake, bertlv_parse_one
from osmocom.utils import hexstr, rpad, h2b, b2h, is_hex
from osmocom.construct import PlmnAdapter, Bytes
from pySim.utils import enc_iccid, dec_iccid, enc_imsi, dec_imsi, sanitize_iccid
from pySim.ts_31_102 import EF_AD, EF_UST, EF_Routing_Indicator, EF_SUCI_Calc_Info, DF_USIM_5GS
from pySim.ts_31_102 import EF_EHPLMNPI, EF_PNN, EF_OPL
from pySim.ts_51_011 import EF_SMSP
from pySim.esim.saip import param_source
from pySim.esim.saip import ProfileElement, ProfileElementSD, ProfileElementSequence, ProfileElementGFM
from pySim.esim.saip import ProfileElementHeader
from pySim.esim.saip import SecurityDomainKey, SecurityDomainKeyComponent
from pySim.esim.saip import FsNodeMF
from pySim.global_platform import KeyUsageQualifier, KeyType

# optimization: instantiate class instance to get the fid only once.
file_path_df_5gs = DF_USIM_5GS().fid
fid_ri = EF_Routing_Indicator().fid
fid_sucici = EF_SUCI_Calc_Info().fid
fid_mf = FsNodeMF().fid

def bertlv_check_integrity(content: bytes):
    """Parse nested BER TLV structure, raising exceptions if anything is wrong."""
    remainder = content
    while len(remainder):
        tdict, _l, v, remainder = bertlv_parse_one(remainder)
        if tdict['constructed']:
            bertlv_check_integrity(v)

def unrpad(s: hexstr, c='f') -> hexstr:
    return hexstr(s.rstrip(c))

def chunks(lst, n):
    """Yield successive n-sized chunks from lst."""
    for i in range(0, len(lst), n):
        yield lst[i:i + n]


def remove_unwanted_tuples_from_list(l: List[Tuple], unwanted_keys: List[str]) -> List[Tuple]:
    """In a list of tuples, remove all tuples whose first part equals 'unwanted_key'."""
    return list(filter(lambda x: x[0] not in unwanted_keys, l))

def file_replace_content(file: List[Tuple], new_content: bytes):
    """Completely replace all fillFileContent of a decoded 'File' with the new_content."""
    # use [:] to avoid making a copy, as we're doing in-place modification of the list here
    file[:] = remove_unwanted_tuples_from_list(file, ['fillFileContent', 'fillFileOffset'])
    file.append(('fillFileContent', new_content))
    return file

class ClassVarMeta(abc.ABCMeta):
    """Metaclass that puts all additional keyword-args into the class. We use this to have one
    class definition for something like a PIN, and then have derived classes for PIN1, PIN2, ..."""
    def __new__(metacls, name, bases, namespace, **kwargs):
        #print("Meta_new_(metacls=%s, name=%s, bases=%s, namespace=%s, kwargs=%s)" % (metacls, name, bases, namespace, kwargs))
        x = super().__new__(metacls, name, bases, namespace)
        for k, v in kwargs.items():
            setattr(x, k, v)
        return x

class ConfigurableParameter(abc.ABC, metaclass=ClassVarMeta):
    r"""Base class representing a part of the eSIM profile that is configurable during the
    personalization process (with dynamic data from elsewhere).

    This class is abstract, you will only use subclasses in practice.

    Subclasses have to implement the apply_val() classmethods, and may choose to override the default validate_val()
    implementation.
    The default validate_val() is a generic validator that uses the following class members (defined in subclasses) to
    configure the validation; if any of them is None, it means that the particular validation is skipped:

    allow_types: a list of types permitted as argument to validate_val(); allow_types = (bytes, str,)
    allow_chars: if val is a str, accept only these characters; allow_chars = "0123456789"
    strip_chars: if val is a str, remove these characters; strip_chars = ' \t\r\n'
    min_len: minimum length of an input str; min_len = 4
    max_len: maximum length of an input str; max_len = 8
    allow_len: permit only specific lengths; allow_len = (8, 16, 32)
    numeric_base: indicate hex / decimal, if any; numeric_base = None; numeric_base = 10; numeric_base = 16

    Subclasses may change the meaning of these by overriding validate_val(), for example that the length counts
    resulting bytes instead of a hexstring length. Most subclasses will be covered by the default validate_val().

    Usage examples, by example of Iccid:

    1) use a ConfigurableParameter instance, with .input_value and .value state::

          iccid = Iccid()
          try:
            iccid.input_value = '123456789012345678'
            iccid.validate()
          except ValueError:
            print(f"failed to validate {iccid.name} == {iccid.input_value}")

          pes = ProfileElementSequence.from_der(der_data_from_file)
          try:
            iccid.apply(pes)
          except ValueError:
            print(f"failed to apply {iccid.name} := {iccid.input_value}")

          changed_der = pes.to_der()

    2) use a ConfigurableParameter class, without state::

          cls = Iccid
          input_val = '123456789012345678'

          try:
            clean_val = cls.validate_val(input_val)
          except ValueError:
            print(f"failed to validate {cls.get_name()} = {input_val}")

          pes = ProfileElementSequence.from_der(der_data_from_file)
          try:
            cls.apply_val(pes, clean_val)
          except ValueError:
            print(f"failed to apply {cls.get_name()} = {input_val}")

          changed_der = pes.to_der()

    """

    # A subclass can set an explicit string as name (like name = "PIN1").
    # If name is left None, then __init__() will set self.name to a name derived from the python class name (like
    # "pin1"). See also the get_name() classmethod when you have no instance at hand.
    name = None
    allow_types = (str, int, )
    allow_chars = None
    strip_chars = None
    min_len = None
    max_len = None
    allow_len = None # a list of specific lengths
    example_input = None
    default_source = None # a param_source.ParamSource subclass
    numeric_base = None # or 10 or 16

    def __init__(self, input_value=None):
        self.input_value = input_value # the raw input value as given by caller
        self.value = None # the processed input value (e.g. with check digit) as produced by validate()

        # if there is no explicit name string set, use the class name
        self.name = self.get_name()

    @classmethod
    def get_name(cls):
        """Return cls.name when it is set, otherwise return the python class name converted from 'CamelCase' to
        'snake_case'.
        When using class *instances*, you can just use my_instance.name.
        When using *classes*, cls.get_name() returns the same name a class instance would have.
        """
        if cls.name:
            return cls.name
        return camel_to_snake(cls.__name__)

    def validate(self):
        """Validate self.input_value and place the result in self.value.
        This is also called implicitly by apply(), if self.value is still None.
        To override validation in a subclass, rather re-implement the classmethod validate_val()."""
        try:
            self.value = self.__class__.validate_val(self.input_value)
        except (TypeError, ValueError, KeyError) as e:
            raise ValueError(f'{self.name}: {e}') from e

    def apply(self, pes: ProfileElementSequence):
        """Place self.value into the ProfileElementSequence at the right place.
        If self.value is None, this implicitly calls self.validate() first, to generate a sanitized self.value from
        self.input_value.
        To override apply() in a subclass, rather override the classmethod apply_val()."""
        if self.value is None:
            self.validate()
            assert self.value is not None
        try:
            self.__class__.apply_val(pes, self.value)
        except (TypeError, ValueError, KeyError) as e:
            raise ValueError(f'{self.name}: {e}') from e

    @classmethod
    def validate_val(cls, val):
        """This is a default implementation, with the behavior configured by subclasses' allow_types...max_len settings.
        subclasses may override this function:
        Validate the contents of val, and raise ValueError on validation errors.
        Return a sanitized version of val, that is ready for cls.apply_val().
        """

        if cls.allow_types is not None:
            if not isinstance(val, cls.allow_types):
                raise ValueError(f'input value must be one of {cls.allow_types}, not {type(val)}')
        elif val is None:
            raise ValueError('there is no value (val is None)')

        if isinstance(val, str):
            if cls.strip_chars is not None:
                val = ''.join(c for c in val if c not in cls.strip_chars)
            if cls.allow_chars is not None:
                if any(c not in cls.allow_chars for c in val):
                    raise ValueError(f"invalid characters in input value {val!r}, valid chars are {cls.allow_chars}")
        elif isinstance(val, io.BytesIO):
            val = val.getvalue()

        if hasattr(val, '__len__'):
            val_len = len(val)
        else:
            # e.g. int length
            val_len = len(str(val))

        if cls.allow_len is not None:
            l = cls.allow_len
            # cls.allow_len could be one int, or a tuple of ints. Wrap a single int also in a tuple.
            if not isinstance(l, (tuple, list)):
                l = (l,)
            if val_len not in l:
                raise ValueError(f'length must be one of {cls.allow_len}, not {val_len}: {val!r}')
        if cls.min_len is not None:
            if val_len < cls.min_len:
                raise ValueError(f'length must be at least {cls.min_len}, not {val_len}: {val!r}')
        if cls.max_len is not None:
            if val_len > cls.max_len:
                raise ValueError(f'length must be at most {cls.max_len}, not {val_len}: {val!r}')
        return val

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        """This is what subclasses implement: store a value in a decoded profile package.
        Write the given val in the right format in all the right places in pes."""
        pass

    @classmethod
    def get_value_from_pes(cls, pes: ProfileElementSequence):
        """Same as get_values_from_pes() but expecting a single value.
           get_values_from_pes() may return values like this:
             [{ 'AlgorithmID': 'Milenage' }, { 'AlgorithmID': 'Milenage' }]
           Instead, ensure that all these entries are identical and would return only
              { 'AlgorithmID': 'Milenage' }.

           This is relevant for any profile element that may appear multiple times in the same PES (only a few),
           where each occurrence should reflect the same value (all currently known parameters).
        """

        val = None
        for v in cls.get_values_from_pes(pes):
            if val is None:
                val = v
            elif val != v:
                raise ValueError(f'get_value_from_pes(): got distinct values: {val!r} != {v!r}')
        return val

    @classmethod
    @abc.abstractmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence) -> Generator:
        """This is what subclasses implement: yield all values from a decoded profile package.
           Find all values in the pes, and yield them decoded to a valid cls.input_value format.
           Should be a generator function, i.e. use 'yield' instead of 'return'.

           Yielded value must be a dict(). Usually, an implementation will return only one key, like

              { "ICCID": "1234567890123456789" }

           Some implementations have more than one value to return, like

              { "IMSI": "00101012345678", "IMSI-ACC" : "5" }

           Implementation example:

             for pe in pes:
                if my_condition(pe):
                    yield { cls.name: b2h(my_bin_value_from(pe)) }
           """
        pass

    @classmethod
    def get_len_range(cls):
        """considering all of min_len, max_len and allow_len, get a tuple of the resulting (min, max) of permitted
        value length. For example, if an input value is an int, which needs to be represented with a minimum nr of
        digits, this function is useful to easily get that minimum permitted length.
        """
        vals = []
        if cls.allow_len is not None:
            if isinstance(cls.allow_len, (tuple, list)):
                vals.extend(cls.allow_len)
            else:
                vals.append(cls.allow_len)
        if cls.min_len is not None:
            vals.append(cls.min_len)
        if cls.max_len is not None:
            vals.append(cls.max_len)
        if not vals:
            return (None, None)
        return (min(vals), max(vals))

    @classmethod
    def get_typical_input_len(cls):
        '''return a good length to use as the visible width of a user interface input field.
           May be overridden by subclasses.
           This default implementation returns the maximum allowed value length -- a good fit for most subclasses.
           '''
        l = cls.get_len_range()[1] or 16
        l = min(10*80, l)
        return l

    @classmethod
    def is_super_of(cls, other_class):
        try:
            return issubclass(other_class, cls)
        except TypeError:
            return False

class DecimalParam(ConfigurableParameter):
    """Decimal digits. The input value may be a string of decimal digits like '012345', or an int. The output of
    validate_val() is a string with only decimal digits 0-9, in the required length with leading zeros if necessary.
    """
    allow_types = (str, int)
    allow_chars = '0123456789'
    numeric_base = 10

    @classmethod
    def validate_val(cls, val):
        if isinstance(val, int):
            min_len, max_len = cls.get_len_range()
            l = min_len or 1
            val = '%0*d' % (l, val)
        return super().validate_val(val)


class DecimalHexParam(DecimalParam):
    """The input value is decimal digits. The decimal value is stored such that each hexadecimal digit represents one
    decimal digit, useful for various PIN type parameters.

    Optionally, the value is stored with padding, for example: rpad = 8 would store '123' as '123fffff'. This is also
    common in PIN type parameters.
    """
    rpad = None
    rpad_char = 'f'

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)
        assert isinstance(val, str)
        val = ''.join('%02x' % ord(x) for x in val)
        if cls.rpad is not None:
            c = cls.rpad_char
            val = rpad(val, cls.rpad, c)
        # a DecimalHexParam subclass expects the apply_val() input to be a bytes instance ready for the pes
        return h2b(val)

    @classmethod
    def decimal_hex_to_str(cls, val):
        """useful for get_values_from_pes() implementations of subclasses"""
        if isinstance(val, bytes):
            val = b2h(val)
        assert isinstance(val, hexstr)
        if cls.rpad is not None:
            c = cls.rpad_char or 'f'
            val = unrpad(val, c)
        return val.to_bytes().decode('ascii')

class IntegerParam(ConfigurableParameter):
    allow_types = (str, int)
    allow_chars = '0123456789'
    numeric_base = 10

    # two integers, if the resulting int should be range limited
    min_val = None
    max_val = None

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)
        val = int(val)
        exceeds_limits = False
        if cls.min_val is not None:
            if val < cls.min_val:
                exceeds_limits = True
        if cls.max_val is not None:
            if val > cls.max_val:
                exceeds_limits = True
        if exceeds_limits:
            raise ValueError(f'Value {val} is out of range, must be [{cls.min_val}..{cls.max_val}]')
        return val

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for valdict in super().get_values_from_pes(pes):
            for key, val in valdict.items():
                if isinstance(val, int):
                    valdict[key] = str(val)
            yield valdict

class BinaryParam(ConfigurableParameter):
    allow_types = (str, io.BytesIO, bytes, bytearray, int)
    allow_chars = '0123456789abcdefABCDEF'
    strip_chars = ' \t\r\n'
    numeric_base = 16
    default_source = param_source.RandomHexDigitSource

    @classmethod
    def validate_val(cls, val):
        # take care that min_len and max_len are applied to the binary length by converting to bytes first
        if isinstance(val, int):
            min_len, _max_len = cls.get_len_range()
            val = '%0*d' % (min_len, val)

        if isinstance(val, str):
            if cls.strip_chars is not None:
                val = ''.join(c for c in val if c not in cls.strip_chars)
            if len(val) & 1:
                raise ValueError('Invalid hexadecimal string, must have even number of digits:'
                                 f' {val!r} {len(val)=}')
            try:
                val = h2b(val)
            except ValueError as e:
                raise ValueError(f'Invalid hexadecimal string: {val!r} {len(val)=}') from e

        val = super().validate_val(val)
        return bytes(val)

    @classmethod
    def get_typical_input_len(cls):
        # override to return twice the length, because of hex digits.
        min_len, max_len = cls.get_len_range()
        if max_len is None:
            return None
        # two hex characters per value octet.
        # (maybe *3 to also allow for spaces?)
        return max_len * 2


class EnumParam(ConfigurableParameter):
    """ConfigurableParameter for named value enumerations.

    Subclasses define an own value_map, and implement their own apply_val() and get_values_from_pes().
    """
    value_map = {
            # For example:
            #'Meaningful label for value 23': 0x23,
            # Where 0x23 is a valid value to use for apply_val(), of any valid type.
        }
    _value_map_reverse = None

    @classmethod
    def validate_val(cls, val):
        orig_val = val
        enum_val = None
        if isinstance(val, str):
            enum_name = val
            enum_val = cls.map_name_to_val(enum_name)

        # if the str is not one of the known value_map.keys(), is it maybe one of value_map.keys()?
        if enum_val is None and val in cls.value_map.values():
            enum_val = val

        if enum_val not in cls.value_map.values():
            raise ValueError(f"{cls.get_name()}: invalid argument: {orig_val!r}. Valid arguments are:"
                             f" {', '.join(cls.value_map.keys())}")

        return enum_val

    @classmethod
    def map_name_to_val(cls, name:str, strict=True):
        val = cls.value_map.get(name)
        if val is not None:
            return val

        clean_name = cls.clean_name_str(name)
        for k, v in cls.value_map.items():
            if clean_name == cls.clean_name_str(k):
                return v

        if strict:
            raise ValueError(f"Problem in {cls.get_name()}: {name!r} is not a known value."
                    f" Known values are: {cls.value_map.keys()!r}")
        return None

    @classmethod
    def map_val_to_name(cls, val, strict=False) -> str:
        if cls._value_map_reverse is None:
            cls._value_map_reverse = dict((v, k) for k, v in cls.value_map.items())

        name = cls._value_map_reverse.get(val)
        if name:
            return name
        if strict:
            raise ValueError(f"Problem in {cls.get_name()}: {val!r} ({type(val)}) is not a known value."
                    f" Known values are: {cls.value_map.values()!r}")
        return None

    @classmethod
    def name_normalize(cls, name:str) -> str:
        return cls.map_val_to_name(cls.map_name_to_val(name))

    @classmethod
    def clean_name_str(cls, val):
        return re.sub('[^0-9A-Za-z]', '', val).lower()


class Iccid(DecimalParam):
    """ICCID Parameter. Input: string of decimal digits.
    If the string of digits is only 18 digits long, add a Luhn check digit."""
    name = 'ICCID'
    min_len = 18
    max_len = 20
    example_input = '998877665544332211'
    default_source = param_source.IncDigitSource

    @classmethod
    def validate_val(cls, val):
        iccid_str = super().validate_val(val)
        return sanitize_iccid(iccid_str)

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        # patch the header
        pes.get_pe_for_type('header').decoded['iccid'] = h2b(rpad(val, 20))
        # patch MF/EF.ICCID
        file_replace_content(pes.get_pe_for_type('mf').decoded['ef-iccid'], h2b(enc_iccid(val)))

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        padded = b2h(pes.get_pe_for_type('header').decoded['iccid'])
        iccid = unrpad(padded)
        yield { cls.name: iccid }

        for pe in pes.get_pes_for_type('mf'):
            iccid_f = pe.files.get('ef-iccid', None)
            if iccid_f is not None:
                yield { cls.name: dec_iccid(b2h(iccid_f.body)) }

class Imsi(DecimalParam):
    """Configurable IMSI. Expects value to be a string of digits. Automatically sets the ACC to
    the last digit of the IMSI."""

    name = 'IMSI'
    min_len = 6
    max_len = 15
    example_input = '00101' + ('0' * 10)
    default_source = param_source.IncDigitSource

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        imsi_str = val
        # we always use the least significant byte of the IMSI as ACC
        acc = (1 << int(imsi_str[-1]))
        # patch ADF.USIM/EF.IMSI
        for pe in pes.get_pes_for_type('usim'):
            file_replace_content(pe.decoded['ef-imsi'], h2b(enc_imsi(imsi_str)))
            file_replace_content(pe.decoded['ef-acc'], acc.to_bytes(2, 'big'))
        # TODO: DF.GSM_ACCESS if not linked?

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('usim'):
            imsi_f = pe.files.get('ef-imsi', None)
            acc_f = pe.files.get('ef-acc', None)
            y = {}
            if imsi_f:
                y[cls.name] = dec_imsi(b2h(imsi_f.body))
            if acc_f:
                y[cls.name + '-ACC'] = b2h(acc_f.body)
            yield y

class SmspTpScAddr(ConfigurableParameter):
    """Configurable SMSC (SMS Service Centre) TP-SC-ADDR. Expects to be a phone number in national or
    international format (designated by a leading +). Automatically sets the NPI to E.164 and the TON based on
    presence or absence of leading +."""

    name = 'SMSP-TP-SC-ADDR'
    allow_chars = '+0123456789'
    strip_chars = ' \t\r\n'
    numeric_base = 10
    max_len = 21 # '+' and 20 digits
    min_len = 0
    example_input = '+49301234567'
    default_source = param_source.ConstantSource

    @staticmethod
    def str_to_tuple(addr_str):
        if addr_str and addr_str[0] == '+':
            digits = addr_str[1:]
            international = True
        else:
            digits = addr_str
            international = False
        return (international, digits)

    @staticmethod
    def tuple_to_str(addr_tuple):
        international, digits = addr_tuple
        if international:
            ret = '+'
        else:
            ret = ''
        ret += digits
        return ret

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)

        addr_tuple = cls.str_to_tuple(str(val))

        international, digits = addr_tuple
        if len(digits) > 20:
            raise ValueError(f'TP-SC-ADDR must not exceed 20 digits: {digits!r}')
        if digits and not digits.isdecimal():
            raise ValueError(f'TP-SC-ADDR must only contain decimal digits: {digits!r}')

        return addr_tuple

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        """val must be a tuple (international[bool], digits[str]).
        For example, an input of "+1234" corresponds to (True, "1234");
        An input of "1234" corresponds to (False, "1234")."""
        international, digits = val
        for pe in pes.get_pes_for_type('usim'):
            # obtain the File instance from the ProfileElementUSIM
            f_smsp = pe.files['ef-smsp']
            #print("SMSP (orig): %s" % f_smsp.body)
            # instantiate the pySim.ts_51_011.EF_SMSP class for decode/encode
            ef_smsp = EF_SMSP()
            # decode the first record; a profile may declare more than one (efFileSize), and the
            # File body then holds all of them
            rec_len = f_smsp.rec_len
            ef_smsp_dec = ef_smsp.decode_record_bin(f_smsp.body[:rec_len], 1)
            # patch the actual number
            ef_smsp_dec['tp_sc_addr']['call_number'] = digits
            # patch the NPI to isdn_e164
            ef_smsp_dec['tp_sc_addr']['ton_npi']['numbering_plan_id'] = 'isdn_e164'
            # patch the TON to international or unknown depending on +
            ef_smsp_dec['tp_sc_addr']['ton_npi']['type_of_number'] = 'international' if international else 'unknown'
            # ensure the parameter_indicators.tp_sc_addr is True
            ef_smsp_dec['parameter_indicators']['tp_sc_addr'] = True

            # alpha_id padding: to make room for a human readable SMSC name that can be provisioned to the profile later
            # on, alpha_id needs to be empty but padded 0xff to some length.
            # - alpha_id is optional, setting alpha_id = '' ensures the IE is present.
            # - the length of the file is 28+Y where Y is the length of the alpha_id -- here the intended length of our padding
            #   (see 3GPP TS 31.102 4.2.27 EF.SMSP). So if we want a maximum length of alpha_id = 14, we set the total
            #   file size to 28+14 = 42.
            # - this file size has to go in two places: encode_record_bin() needs to know the length to encode the right
            #   length of fillFileContent.
            # - the f_smsp needs to show the right file size in the PES, as in
            #      'ef-smsp': [('fileDescriptor', {'efFileSize': '2a', ...
            #   (where 2a == 42)
            # - To generate the right amount of fillFileContent, pass total_len=42 to encode_record_bin().
            # - To show the right size in the PES, set f_smsp.rec_len = 42
            ef_smsp_dec['alpha_id'] = ''

            # we can set this to choose a fixed length:
            # f_smsp.rec_len = 42
            # but leave rec_len unchanged to keep the same length as was found in the eSIM template.

            # re-encode the first record into the File body, keeping any records after it.
            record = ef_smsp.encode_record_bin(ef_smsp_dec, 1, total_len=rec_len)
            f_smsp.body = record + f_smsp.body[rec_len:]
            # re-generate the pe.decoded member from the File instance
            pe.file2pe(f_smsp)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('usim'):
            f_smsp = pe.files['ef-smsp']
            ef_smsp = EF_SMSP()
            ef_smsp_dec = ef_smsp.decode_record_bin(f_smsp.body[:f_smsp.rec_len], 1)

            tp_sc_addr = ef_smsp_dec.get('tp_sc_addr', None)

            digits = tp_sc_addr.get('call_number', None)

            ton_npi = tp_sc_addr.get('ton_npi', None)
            international = ton_npi.get('type_of_number', None)
            international = (international == 'international')

            yield { cls.name: cls.tuple_to_str((international, digits)) }


class MncLen(EnumParam):
    """MNC length. Must be either 2 or 3. Sets only the MNC length field in EF-AD (Administrative Data)."""
    name = 'MNC-LEN'
    value_map = { '2': 2, '3': 3 }
    default_source = param_source.ConstantSource
    example_input = '2'

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        """val must be an int: either 2 or 3"""
        for pe in pes.get_pes_for_type('usim'):
            if not hasattr(pe, 'files'):
                continue
            f_ad = pe.files.get('ef-ad')
            if not f_ad:
                continue
            # decode existing values
            if not f_ad.body:
                continue
            try:
                ef_ad = EF_AD()
                ef_ad_dec = ef_ad.decode_bin(f_ad.body)
            except StreamError:
                continue
            if 'mnc_len' not in ef_ad_dec:
                continue
            # change mnc_len
            ef_ad_dec['mnc_len'] = val
            # re-encode into the File body
            f_ad.body = ef_ad.encode_bin(ef_ad_dec)
            pe.file2pe(f_ad)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('usim'):
            if not hasattr(pe, 'files'):
                continue
            f_ad = pe.files.get('ef-ad', None)
            if f_ad is None:
                continue

            try:
                ef_ad = EF_AD()
                ef_ad_dec = ef_ad.decode_bin(f_ad.body)
            except StreamError:
                continue

            mnc_len = ef_ad_dec.get('mnc_len', None)
            if mnc_len is None:
                continue

            yield { cls.name: cls.map_val_to_name(int(mnc_len)) }


class SdKey(BinaryParam):
    """Configurable Security Domain (SD) Key.  Value is presented as bytes.
       Non-abstract implementations are generated in SdKey.generate_sd_key_classes"""
    # these will be set by subclasses
    key_type = None
    kvn = None
    key_id = None
    key_usage_qual = None

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        set_components = [ SecurityDomainKeyComponent(cls.key_type, val) ]

        for pe in pes.pe_list:
            if pe.type != 'securityDomain':
                continue
            assert isinstance(pe, ProfileElementSD)

            key = pe.find_key(key_version_number=cls.kvn, key_id=cls.key_id)
            if not key:
                # Could not find matching key to patch, create a new one
                key_usage_qualifier = KeyUsageQualifier.parse(bytes([cls.key_usage_qual]))
                key = SecurityDomainKey(
                        key_version_number=cls.kvn,
                        key_id=cls.key_id,
                        key_usage_qualifier=key_usage_qualifier,
                        key_components=set_components,
                        )
                pe.add_key(key)
            else:
                # A key of this KVN and ID already exists in the profile.

                # Keep the key_usage_qualifier as it was in the profile, so skip this here:
                # key.key_usage_qualifier = cls.key_usage_qual

                key.key_components = set_components

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.pe_list:
            if pe.type != 'securityDomain':
                continue
            assert isinstance(pe, ProfileElementSD)

            key = pe.find_key(key_version_number=cls.kvn, key_id=cls.key_id)
            if not key:
                continue
            kc = key.get_key_component(cls.key_type)
            if kc:
                yield { cls.name: b2h(kc) }


    LEN_128 = (16,)
    LEN_128_192_256 = (16, 24, 32)
    LEN_128_256 = (16, 32)

    DES =    ('DES', dict(key_type=KeyType.des, allow_len=LEN_128) )
    AES =    ('AES', dict(key_type=KeyType.aes, allow_len=LEN_128_192_256) )

    ENC =    ('ENC', dict(key_id=0x01, key_usage_qual=0x18) )
    MAC =    ('MAC', dict(key_id=0x02, key_usage_qual=0x14) )
    DEK =    ('DEK', dict(key_id=0x03, key_usage_qual=0x48) )

    TLSPSK_PSK = ('TLSPSK', dict(key_type=KeyType.tls_psk, key_id=0x01, key_usage_qual=0x3c, allow_len=LEN_128_192_256) )
    TLSPSK_DEK = ('DEK',    dict(key_id=0x02, key_usage_qual=0x48) )

    # THIS IS THE LIST that controls which SdKeyXxx subclasses exist:
    SD_KEY_DEFS = (
        # name    KVN                     x variants            x variants
        ('SCP02', (0x20, 0x21, 0x22, 0xff), (AES, ),              (ENC, MAC, DEK) ),
        ('SCP03', (0x30, 0x31, 0x32),       (AES, ),              (ENC, MAC, DEK) ),
        ('SCP80', (0x01, 0x02, 0x03),       (DES, AES),           (ENC, MAC, DEK) ),

        # key_id=1
        ('SCP81', (0x40, 0x41, 0x42),       (TLSPSK_PSK, ),                       ),
        # key_id=2
        ('SCP81', (0x40, 0x41, 0x42),       (DES, AES),           (TLSPSK_DEK, )  ),
    )

    all_implementations = None

    @classmethod
    def generate_sd_key_classes(cls, sd_key_defs=SD_KEY_DEFS):
        '''This generates python classes to be exported in this module, as subclasses of class SdKey.

        We create SdKey subclasses dynamically from a list.
        You can list all of them via:
          from pySim.esim.saip.personalization import SdKey
          SdKey.all_implementations
        or
          print('\n'.join(sorted(f'{x.__name__}\t{x.name}' for x in SdKey.all_implementations)))

        at time of writing this comment, this prints:

        SdKeyScp02Kvn20AesDek	SCP02-KVN20-AES-DEK
        SdKeyScp02Kvn20AesEnc	SCP02-KVN20-AES-ENC
        SdKeyScp02Kvn20AesMac	SCP02-KVN20-AES-MAC
        SdKeyScp02Kvn21AesDek	SCP02-KVN21-AES-DEK
        SdKeyScp02Kvn21AesEnc	SCP02-KVN21-AES-ENC
        SdKeyScp02Kvn21AesMac	SCP02-KVN21-AES-MAC
        SdKeyScp02Kvn22AesDek	SCP02-KVN22-AES-DEK
        SdKeyScp02Kvn22AesEnc	SCP02-KVN22-AES-ENC
        SdKeyScp02Kvn22AesMac	SCP02-KVN22-AES-MAC
        SdKeyScp02KvnffAesDek	SCP02-KVNff-AES-DEK
        SdKeyScp02KvnffAesEnc	SCP02-KVNff-AES-ENC
        SdKeyScp02KvnffAesMac	SCP02-KVNff-AES-MAC
        SdKeyScp03Kvn30AesDek	SCP03-KVN30-AES-DEK
        SdKeyScp03Kvn30AesEnc	SCP03-KVN30-AES-ENC
        SdKeyScp03Kvn30AesMac	SCP03-KVN30-AES-MAC
        SdKeyScp03Kvn31AesDek	SCP03-KVN31-AES-DEK
        SdKeyScp03Kvn31AesEnc	SCP03-KVN31-AES-ENC
        SdKeyScp03Kvn31AesMac	SCP03-KVN31-AES-MAC
        SdKeyScp03Kvn32AesDek	SCP03-KVN32-AES-DEK
        SdKeyScp03Kvn32AesEnc	SCP03-KVN32-AES-ENC
        SdKeyScp03Kvn32AesMac	SCP03-KVN32-AES-MAC
        SdKeyScp80Kvn01AesDek	SCP80-KVN01-AES-DEK
        SdKeyScp80Kvn01AesEnc	SCP80-KVN01-AES-ENC
        SdKeyScp80Kvn01AesMac	SCP80-KVN01-AES-MAC
        SdKeyScp80Kvn01DesDek	SCP80-KVN01-DES-DEK
        SdKeyScp80Kvn01DesEnc	SCP80-KVN01-DES-ENC
        SdKeyScp80Kvn01DesMac	SCP80-KVN01-DES-MAC
        SdKeyScp80Kvn02AesDek	SCP80-KVN02-AES-DEK
        SdKeyScp80Kvn02AesEnc	SCP80-KVN02-AES-ENC
        SdKeyScp80Kvn02AesMac	SCP80-KVN02-AES-MAC
        SdKeyScp80Kvn02DesDek	SCP80-KVN02-DES-DEK
        SdKeyScp80Kvn02DesEnc	SCP80-KVN02-DES-ENC
        SdKeyScp80Kvn02DesMac	SCP80-KVN02-DES-MAC
        SdKeyScp80Kvn03AesDek	SCP80-KVN03-AES-DEK
        SdKeyScp80Kvn03AesEnc	SCP80-KVN03-AES-ENC
        SdKeyScp80Kvn03AesMac	SCP80-KVN03-AES-MAC
        SdKeyScp80Kvn03DesDek	SCP80-KVN03-DES-DEK
        SdKeyScp80Kvn03DesEnc	SCP80-KVN03-DES-ENC
        SdKeyScp80Kvn03DesMac	SCP80-KVN03-DES-MAC
        SdKeyScp81Kvn40AesDek	SCP81-KVN40-AES-DEK
        SdKeyScp81Kvn40DesDek	SCP81-KVN40-DES-DEK
        SdKeyScp81Kvn40Tlspsk	SCP81-KVN40-TLSPSK
        SdKeyScp81Kvn41AesDek	SCP81-KVN41-AES-DEK
        SdKeyScp81Kvn41DesDek	SCP81-KVN41-DES-DEK
        SdKeyScp81Kvn41Tlspsk	SCP81-KVN41-TLSPSK
        SdKeyScp81Kvn42AesDek	SCP81-KVN42-AES-DEK
        SdKeyScp81Kvn42DesDek	SCP81-KVN42-DES-DEK
        SdKeyScp81Kvn42Tlspsk	SCP81-KVN42-TLSPSK
        '''

        SdKey.all_implementations = []

        def camel(s):
            return s[:1].upper() + s[1:].lower()

        def do_variants(name, kvn, remaining_variants, labels=[], attrs={}):
            'recurse to unfold as many variants as there may be'
            if remaining_variants:
                # not a leaf node, collect more labels and attrs
                variants = remaining_variants[0]
                remaining_variants = remaining_variants[1:]

                for label, valdict in variants:
                    # pass copies to recursion
                    inner_labels = list(labels)
                    inner_attrs = dict(attrs)

                    inner_labels.append(label)
                    inner_attrs.update(valdict)
                    do_variants(name, kvn, remaining_variants,
                                labels=inner_labels,
                                attrs=inner_attrs)
                return

            # leaf node. create a new class with all the accumulated vals
            parts = [name, f'KVN{kvn:02x}',] + labels
            cls_label = '-'.join(p for p in parts if p)

            parts = ['Sd', 'Key', name, f'Kvn{kvn:02x}'] + labels
            clsname = ''.join(camel(p) for p in parts)

            max_key_len = attrs.get('allow_len')[-1]

            attrs.update({
                'name' : cls_label,
                'kvn': kvn,
                'example_input': f'00*{max_key_len}',
                })

            # below line is like
            # class SdKeyScpNNKvnXXYyyZzz(SdKey):
            #     <set attrs>
            cls_def = type(clsname, (cls,), attrs)

            # for some unknown reason, subclassing from abc.ABC makes cls_def.__module__ == 'abc',
            # but we don't want 'abc.SdKeyScp03Kvn32AesEnc'.
            # Make sure it is 'pySim.esim.saip.personalization.SdKeyScp03Kvn32AesEnc'
            cls_def.__module__ = __name__

            globals()[clsname] = cls_def
            SdKey.all_implementations.append(cls_def)


        for items in sd_key_defs:
            name, kvns = items[:2]
            variants = items[2:]
            for kvn in kvns:
                do_variants(name, kvn, variants)

# this creates all of the classes named like SdKeyScp02Kvn20AesDek to be published in this python module:
SdKey.generate_sd_key_classes()

def obtain_all_pe_from_pelist(l: List[ProfileElement], wanted_type: str) -> ProfileElement:
    return (pe for pe in l if pe.type == wanted_type)

def obtain_singleton_pe_from_pelist(l: List[ProfileElement], wanted_type: str) -> ProfileElement:
    filtered = list(filter(lambda x: x.type == wanted_type, l))
    assert len(filtered) == 1
    return filtered[0]

def obtain_first_pe_from_pelist(l: List[ProfileElement], wanted_type: str) -> ProfileElement:
    filtered = list(filter(lambda x: x.type == wanted_type, l))
    return filtered[0]

class Puk(DecimalHexParam):
    """Configurable PUK (Pin Unblock Code). String ASCII-encoded digits."""
    allow_len = 8
    rpad = 16
    keyReference = None
    example_input = f'0*{allow_len}'
    default_source = param_source.RandomDigitSource

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        val_bytes = val
        mf_pes = pes.pes_by_naa['mf'][0]
        pukCodes = obtain_singleton_pe_from_pelist(mf_pes, 'pukCodes')
        for pukCode in pukCodes.decoded['pukCodes']:
            if pukCode['keyReference'] == cls.keyReference:
                pukCode['pukValue'] = val_bytes
                return
        raise ValueError("input template UPP has unexpected structure:"
                         f" cannot find pukCode with keyReference={cls.keyReference}")

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        mf_pes = pes.pes_by_naa['mf'][0]
        for pukCodes in obtain_all_pe_from_pelist(mf_pes, 'pukCodes'):
            for pukCode in pukCodes.decoded['pukCodes']:
                if pukCode['keyReference'] == cls.keyReference:
                    yield { cls.name: cls.decimal_hex_to_str(pukCode['pukValue']) }

class Puk1(Puk):
    name = 'PUK1'
    keyReference = 0x01

class Puk2(Puk):
    name = 'PUK2'
    keyReference = 0x81

class Pin(DecimalHexParam):
    """Configurable PIN (Personal Identification Number).  String of digits."""
    rpad = 16
    min_len = 4
    max_len = 8
    example_input = f'0*{max_len}'
    default_source = param_source.RandomDigitSource
    keyReference = None

    @staticmethod
    def _apply_pinvalue(pe: ProfileElement, keyReference, val_bytes):
        for pinCodes in obtain_all_pe_from_pelist(pe, 'pinCodes'):
            if pinCodes.decoded['pinCodes'][0] != 'pinconfig':
                continue

            for pinCode in pinCodes.decoded['pinCodes'][1]:
                if pinCode['keyReference'] == keyReference:
                     pinCode['pinValue'] = val_bytes
                     return True
        return False

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        val_bytes = val
        if not cls._apply_pinvalue(pes.pes_by_naa['mf'][0], cls.keyReference, val_bytes):
            raise ValueError('input template UPP has unexpected structure:'
                             + f' {cls.get_name()} cannot find pinCode with keyReference={cls.keyReference}')

    @classmethod
    def _read_all_pinvalues_from_pe(cls, pe: ProfileElement):
        "This is a separate function because subclasses may feed different pe arguments."
        for pinCodes in obtain_all_pe_from_pelist(pe, 'pinCodes'):
            if pinCodes.decoded['pinCodes'][0] != 'pinconfig':
                continue

            for pinCode in pinCodes.decoded['pinCodes'][1]:
                if pinCode['keyReference'] == cls.keyReference:
                    yield { cls.name: cls.decimal_hex_to_str(pinCode['pinValue']) }

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        yield from cls._read_all_pinvalues_from_pe(pes.pes_by_naa['mf'][0])

class Pin1(Pin):
    name = 'PIN1'
    example_input = '0*4'  # PIN are usually 4 digits
    keyReference = 0x01

class Pin2(Pin1):
    name = 'PIN2'
    keyReference = 0x81

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        val_bytes = val
        # PIN2 is special: telecom + usim + isim + csim
        for naa in pes.pes_by_naa:
            if naa not in ['usim','isim','csim','telecom']:
                continue
            for instance in pes.pes_by_naa[naa]:
                if not cls._apply_pinvalue(instance, cls.keyReference, val_bytes):
                    raise ValueError('input template UPP has unexpected structure:'
                            + f' {cls.get_name()} cannot find pinCode with keyReference={cls.keyReference} in {naa=}')

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for naa in pes.pes_by_naa:
            if naa not in ['usim','isim','csim','telecom']:
                continue
            for pe in pes.pes_by_naa[naa]:
                yield from cls._read_all_pinvalues_from_pe(pe)

class Adm1(Pin):
    name = 'ADM1'
    keyReference = 0x0A

class Adm2(Adm1):
    name = 'ADM2'
    keyReference = 0x0B

class AlgoConfig(ConfigurableParameter):
    algo_config_key = None

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        found = 0
        for pe in pes.get_pes_for_type('akaParameter'):
            algoConfiguration = pe.decoded['algoConfiguration']
            if algoConfiguration[0] != 'algoParameter':
                continue
            algoConfiguration[1][cls.algo_config_key] = val
            found += 1
        if not found:
            raise ValueError('input template UPP has unexpected structure:'
                             f' {cls.__name__} cannot find algoParameter with key={cls.algo_config_key}')

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('akaParameter'):
            algoConfiguration = pe.decoded['algoConfiguration']
            if len(algoConfiguration) < 2:
                continue
            if algoConfiguration[0] != 'algoParameter':
                continue
            if not algoConfiguration[1]:
                continue
            val = algoConfiguration[1].get(cls.algo_config_key, None)
            if val is None:
                continue
            if isinstance(val, bytes):
                val = b2h(val)
            # if it is an int (algorithmID), just pass thru as int
            yield { cls.name: val }

class AlgorithmID(EnumParam, AlgoConfig):
    """use validate_val() from EnumParam, and apply_val() from AlgoConfig.
    In get_values_from_pes(), return enum value names, not raw values."""
    name = "Algorithm"
    # as in pySim/esim/asn1/saip/PE_Definitions-3.3.1.asn
    value_map = {
            "Milenage" : 1,
            "TUAK" : 2,
            "usim-test" : 3,
        }
    algo_config_key = 'algorithmID'
    example_input = "Milenage"
    default_source = param_source.ConstantSource

    # EnumParam.validate_val() returns the int values from value_map

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        # return enum names, not raw values.
        # use of super(): this intends to call AlgoConfig.get_values_from_pes() so that the cls argument is this cls
        # here (AlgorithmID); i.e. AlgoConfig.get_values_from_pes(pes) doesn't work, because AlgoConfig needs to look up
        # cls.algo_config_key.
        for d in super(cls, cls).get_values_from_pes(pes):
            if cls.name in d:
                # convert int to value string
                val = d[cls.name]
                d[cls.name] = cls.map_val_to_name(val, strict=True)
            yield d

class K(BinaryParam, AlgoConfig):
    """use validate_val() from BinaryParam, and apply_val() from AlgoConfig"""
    name = 'K'
    algo_config_key = 'key'
    allow_len = (128 // 8, 256 // 8) # length in bytes (from BinaryParam); TUAK also allows 256 bit
    example_input = f'00*{allow_len[0]}'

class Opc(K):
    name = 'OPc'
    algo_config_key = 'opc'

class MilenageRotationConstants(BinaryParam, AlgoConfig):
    """rotation constants r1,r2,r3,r4,r5 of Milenage, Range 0..127. See 3GPP TS 35.206 Sections 2.3 + 5.3.
    Provided as octet-string concatenation of all 5 constants.  Expects a bytes-like object of length 5, with
    each byte in the range of 0..127.  The default value by 3GPP is '4000204060' (hex notation)"""
    name = 'MilenageRotation'
    algo_config_key = 'rotationConstants'
    allow_len = 5 # length in bytes (from BinaryParam)
    example_input = '40 00 20 40 60'
    default_source = param_source.ConstantSource

    @classmethod
    def validate_val(cls, val):
        "allow_len checks the length, this in addition checks the value range"
        val = super().validate_val(val)
        assert isinstance(val, bytes)
        if any(r > 127 for r in val):
            raise ValueError('r values must be in the range 0..127')
        return val

class MilenageXoringConstants(BinaryParam, AlgoConfig):
    """XOR-ing constants c1,c2,c3,c4,c5 of Milenage, 128bit each. See 3GPP TS 35.206 Sections 2.3 + 5.3.
    Provided as octet-string concatenation of all 5 constants. The default value by 3GPP is the concatenation
    of::

     00000000000000000000000000000000
     00000000000000000000000000000001
     00000000000000000000000000000002
     00000000000000000000000000000004
     00000000000000000000000000000008

    """
    name = 'MilenageXOR'
    algo_config_key = 'xoringConstants'
    allow_len = 80 # length in bytes (from BinaryParam)
    example_input = ('00000000000000000000000000000000'
                     ' 00000000000000000000000000000001'
                     ' 00000000000000000000000000000002'
                     ' 00000000000000000000000000000004'
                     ' 00000000000000000000000000000008')
    default_source = param_source.ConstantSource

class TuakNumberOfKeccak(IntegerParam, AlgoConfig):
    """Number of iterations of Keccak-f[1600] permutation as recomended by Section 7.2 of 3GPP TS 35.231"""
    name = 'KECCAK-N'
    algo_config_key = 'numberOfKeccak'
    min_val = 1
    max_val = 255
    example_input = '1'
    default_source = param_source.ConstantSource
    numeric_base = None  # indicate that this won't need random number sources


class EfUstServiceParam(EnumParam):
    """superclass for EF-UST service flag parameters"""
    service_idx = 0
    value_map = { 'enabled': True, 'disabled': False }
    default_source = param_source.ConstantSource
    example_input = sorted(value_map.keys())[0]

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        for pe in pes.get_pes_for_type('usim'):
            f_ust = pe.files['ef-ust']
            ef_ust = EF_UST()
            ust = ef_ust.decode_bin(f_ust.body)

            ust[cls.service_idx]['activated'] = val

            f_ust.body = ef_ust.encode_bin(ust)
            pe.file2pe(f_ust)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('usim'):
            f_ust = pe.files.get('ef-ust', None)
            if not f_ust:
                continue
            ef_ust = EF_UST()
            try:
                ust = ef_ust.decode_bin(f_ust.body)

                service_flag = ust[cls.service_idx]['activated']
                yield { cls.name: cls.map_val_to_name(service_flag) }
            except:
                pass

class SuciActive(EfUstServiceParam):
    """EF-UST service nr 124: enable or disable the SUCI service."""
    service_idx = 124
    name = '5G-SUCI-active'
    value_map = { 'SUCI-off': False, 'SUCI-on': True }
    example_input = 'SUCI-on'

class SuciInUsim(EfUstServiceParam):
    """EF-UST service nr 125: calculate SUCI in UE or in USIM"""
    service_idx = 125
    name = '5G-SUCI-in-USIM'
    value_map = { 'SUCI-in-UE': False, 'SUCI-in-USIM': True }
    example_input = 'SUCI-in-USIM'

class SuciRi(ConfigurableParameter):
    """SUCI Routing Indicator as in section 4.4.11.11 of 3GPP TS 31.102"""
    name = '5G-SUCI-RI'
    allow_chars = '0123456789'
    min_len = 1
    max_len = 4
    allow_types = (str,)
    example_input = '0'
    default_source = param_source.ConstantSource

    KEY_RI = "routing_indicator"

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        for pe in pes.get_pes_for_type('df-5gs'):
            f_ri = pe.files.get('ef-routing-indicator', None)
            if f_ri is None:
                continue
            ef_ri = EF_Routing_Indicator()
            ri = ef_ri.decode_bin(f_ri.body)

            ri[cls.KEY_RI] = str(val)

            f_ri.body = ef_ri.encode_bin(ri)
            pe.file2pe(f_ri)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('df-5gs'):
            f_ri = pe.files.get('ef-routing-indicator', None)
            if f_ri is None:
                continue
            ef_ri = EF_Routing_Indicator()
            try:
                ri = ef_ri.decode_bin(f_ri.body)
                yield { cls.name: ri.get(cls.KEY_RI) }
            except:
                pass

class SuciCalcInfoParameter(ConfigurableParameter):
    """SUCI Calculation Information as in section 4.4.11.8 of 3GPP TS 31.102"""
    name = '5G-SUCI-CalcInfo'
    default_source = param_source.ConstantSource
    allow_types = (str,)
    example_input = '{"prot_scheme_id_list": [], "hnet_pubkey_list": []}'

    PE_IN_UE = ("df-5gs", "ef-suci-calc-info")
    PE_IN_USIM = ("df-saip", "ef-suci-calc-info-usim")
    suci_calc_info_pe = None

    @classmethod
    def get_typical_input_len(cls):
        return 800 # ~10 lines

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)

        if not val:
            val = "{}"

        # check that it is a dict something like
        # {
        #     "prot_scheme_id_list": [
        #         {"priority": 0, "identifier": 2, "key_index": 1},
        #         {"priority": 1, "identifier": 1, "key_index": 2},
        #         ],
        #     "hnet_pubkey_list": [
        #         {"hnet_pubkey_identifier": 27,
        #          "hnet_pubkey": "0472DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD15A7DED52FCBB097A4ED250E036C7B9C8C7004C4EEDC4F068CD7BF8D3F900E3B4"},
        #         {"hnet_pubkey_identifier": 30,
        #          "hnet_pubkey": "5A8D38864820197C3394B92613B20B91633CBD897119273BF8E4A6F4EEC0A650"},
        #          ],
        # }

        try:
            d = json.loads(val)
        except json.decoder.JSONDecodeError as e:
            raise ValueError(f"Cannot parse SUCI Calc Info: {e}") from e

        KEY_PSI_LIST = 'prot_scheme_id_list'
        KEY_HPK_LIST = 'hnet_pubkey_list'
        KEYS_D = set((KEY_HPK_LIST, KEY_PSI_LIST))
        KEYS_PSI = set(('identifier', 'key_index', 'priority'))
        KEYS_HPK = set(('hnet_pubkey_identifier', 'hnet_pubkey'))

        if not d:
            d = { KEY_PSI_LIST: [], KEY_HPK_LIST: [] }

        if not (isinstance(d, dict)
                and set(d.keys()) == KEYS_D):
            raise ValueError(f"Unexpected structure in SUCI Calc Info: expected dict with entries {KEYS_D}")

        psi = d.get(KEY_PSI_LIST, None)
        if not all((set(e.keys()) == KEYS_PSI) for e in psi):
            raise ValueError("Unexpected structure in SUCI Calc Info:"
                             f" in {KEY_PSI_LIST}, expected dict with entries {KEYS_PSI}")

        hpk = d.get(KEY_HPK_LIST, None)
        if not all((set(e.keys()) == KEYS_HPK) for e in hpk):
            raise ValueError("Unexpected structure in SUCI Calc Info:"
                             f" in {KEY_HPK_LIST}, expected dict with entries {KEYS_HPK}")
        return d

    @classmethod
    def _apply_suci(cls, pes: ProfileElementSequence, val, pe_type="df-5gs", pe_file="ef-suci-calc-info"):
        for pe in pes.get_pes_for_type(pe_type):
            f_sucici = pe.files.get(pe_file, None)
            if not f_sucici:
                continue
            ef_sucici = EF_SUCI_Calc_Info()
            body = ef_sucici.encode_bin(val)


            # 0xff pad up to the existing file size, so that the underlying template doesn't come through
            is_size = f_sucici.file_size
            body = rpad(body, is_size, b'\xff')
            f_sucici.body = body
            pe.file2pe(f_sucici)

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        cls._apply_suci(pes, val, *cls.suci_calc_info_pe)

    @staticmethod
    def normalize_sucici(sucici:dict):
        """Normalize the CalcInfo dict so it can be json encoded:
           convert bytes to hex strings."""
        if not sucici:
            sucici = {}

        for hnet_pubkey in sucici.get('hnet_pubkey_list', ()):
            val = hnet_pubkey['hnet_pubkey']
            if isinstance(val, bytes):
                val = b2h(val)
                hnet_pubkey['hnet_pubkey'] = val

        return sucici

    @classmethod
    def _get_suci(cls, pes: ProfileElementSequence, pe_type="df-5gs", pe_file="ef-suci-calc-info"):
        for pe in pes.get_pes_for_type(pe_type):
            f_sucici = pe.files.get(pe_file, None)
            if not f_sucici:
                continue
            ef_sucici = EF_SUCI_Calc_Info()
            sucici = ef_sucici.decode_bin(f_sucici.body)

            # normalize to string (bytes cannot go into json)
            sucici = cls.normalize_sucici(sucici)

            yield { cls.name: json.dumps(sucici) }

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        yield from cls._get_suci(pes, *cls.suci_calc_info_pe)

class SuciCalcInfoUe(SuciCalcInfoParameter):
    """SUCI Calculation Information as in section 4.4.11.8 of 3GPP TS 31.102, readable by UE (DF-5GS)"""
    name = '5G-SUCI-CalcInfo-UE'
    suci_calc_info_pe = SuciCalcInfoParameter.PE_IN_UE

class SuciCalcInfoUsim(SuciCalcInfoParameter):
    """SUCI Calculation Information as in section 4.4.11.8 of 3GPP TS 31.102, readable only by USIM (DF-SAIP)"""
    name = '5G-SUCI-CalcInfo-USIM'
    suci_calc_info_pe = SuciCalcInfoParameter.PE_IN_USIM

def get_gfm(pes: ProfileElementSequence):
    """yield all ProfileElementGFM from a pes"""
    for gfm in pes.get_pes_for_type('genericFileManagement'):
        if isinstance(gfm, ProfileElementGFM):
            yield gfm

def gfm_find_ef(pes: ProfileElementSequence, *path_elements:bytes):
    """return the GFM file object for the given file_path/ef_fid"""
    ef_path = ProfileElementGFM.path_str(fid_mf, path_elements)
    for gfm in get_gfm(pes):
        ef = gfm.files.get(ef_path, None)
        if ef is None:
            continue
        yield ef

# genericFileManagement 5G params

def pes_get_adf_fid(pes:ProfileElementSequence, naa_name="usim", adf_name="adf-usim"):
    """The fileID for ADF can vary per profile. Find this profile's fileID."""
    adf = pes.get_pe_for_type(naa_name)
    return adf.decoded[adf_name][0][1]['fileID']

def mk_adf_df_path(pes, naa:str, adf:str, file_path:bytes) -> bytes:
    adf_file_id = pes_get_adf_fid(pes, naa, adf)
    return b''.join((adf_file_id, file_path))

def gfm_get_file_content(pes: ProfileElementSequence, naa:str, adf:str, *path_elements:bytes) -> bytes:
    """return the content of an EF in genericFileManagement"""
    adf_fid = pes_get_adf_fid(pes, naa, adf)
    data = []
    for ef in gfm_find_ef(pes, adf_fid, *path_elements):
        data.append(ef.body)

    return data

def gfm_set_file_content(pes: ProfileElementSequence, file_content:bytes, naa:str, adf:str, *path_elements:[bytes]) -> int:
    """replace the content of an already existing EF in genericFileManagement.
    The idea is that a template contains an EF definition in a genericFileManagement PE, and we want to edit that EF."""
    adf_fid = pes_get_adf_fid(pes, naa, adf)

    # There could be any number of GFM PE each editing EF contents here or there.
    # Try to gracefully handle most situations: set the full file content on the last EF we find in any GFM section.
    last = None
    for ef in gfm_find_ef(pes, adf_fid, *path_elements):
        last = ef
        break

    if last:
        ef.body = file_content
        for gfm in get_gfm(pes):
            gfm.files2pe()

    return last

class GfmSuciRi(SuciRi):
    """SUCI Routing Indicator as in section 4.4.11.11 of 3GPP TS 31.102,
       applied via General File Management. Intended for SAIP 2.1 profiles."""
    name = 'GFM-5G-SUCI-RI'

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        ri = {
            "routing_indicator": str(val),
            "rfu": "ffff"
        }
        ef_ri = EF_Routing_Indicator()
        found = gfm_set_file_content(pes,
                                     ef_ri.encode_bin(ri),
                                     'usim', 'adf-usim', file_path_df_5gs, fid_ri)
        if not found:
            raise ValueError(f"No target file found, Cannot apply {cls.name} = {ri}")

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        data = gfm_get_file_content(pes, 'usim', 'adf-usim', file_path_df_5gs, fid_ri)
        if not data:
            return

        data = b''.join(data)
        if not data:
            return

        ef_ri = EF_Routing_Indicator()
        ri = ef_ri.decode_bin(data)
        yield { cls.name: ri.get(cls.KEY_RI) }

class GfmSuciCalcInfoUe(SuciCalcInfoUe):
    """SUCI Calculation Information as in section 4.4.11.8 of 3GPP TS 31.102, readable by UE (DF-5GS),
       applied via General File Management. Intended for SAIP 2.1 profiles."""
    name = 'GFM-5G-SUCI-CalcInfo-UE'

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        if not isinstance(val, dict):
            raise ValueError("val should be a dict, after 'val = SuciCalcInfoParameter.validate_val(val)'")

        ef_sucici = EF_SUCI_Calc_Info()
        body = ef_sucici.encode_bin(val)
        found = gfm_set_file_content(pes,
                                     body,
                                     'usim', 'adf-usim', file_path_df_5gs, fid_sucici)
        if not found:
            raise ValueError(f"No target file found, Cannot apply {cls.name} = {val}")

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        data = gfm_get_file_content(pes, 'usim', 'adf-usim', file_path_df_5gs, fid_sucici)
        if not data:
            return

        data = b''.join(data)
        if not data:
            return

        ef_sucici = EF_SUCI_Calc_Info()
        sucici = ef_sucici.decode_bin(data)
        sucici = cls.normalize_sucici(sucici)
        yield { cls.name: json.dumps(sucici) }


class EuiccMandatoryServiceParam(EnumParam):
    """superclass for managing items of the ProfileHeader / eUICC-Mandatory-services ServicesList"""
    service_name = None
    value_map = { 'mandatory': True, 'optional': False }
    default_source = param_source.ConstantSource
    example_input = sorted(value_map.keys())[0]

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        for pe in pes.get_pes_for_type('header'):
            assert isinstance(pe, ProfileElementHeader)
            if val:
                pe.mandatory_service_add(cls.service_name)
            else:
                # explicitly check to avoid exception when the service is already not-present
                if pe.mandatory_service_present(cls.service_name):
                    pe.mandatory_service_remove(cls.service_name)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('header'):
            assert isinstance(pe, ProfileElementHeader)
            val = pe.mandatory_service_present(cls.service_name)
            yield { cls.name: cls.map_val_to_name(val) }

class EuiccMandatoryServiceGetIdentity(EuiccMandatoryServiceParam):
    """eUICC Mandatory Services: get-identity. The eUICC must be capable of providing a 5G identity using SUCI-CalcInfo
    located in the USIM's DF-SAIP, see parameter 5G-SUCI-CalcInfo-USIM."""
    name = '5G-eUICC-get-identity'
    service_name = 'get-identity'

class EuiccMandatoryServiceProfileA(EuiccMandatoryServiceParam):
    """eUICC Mandatory Services: profile-a-x25519. The eUICC must be able to estblish a 5G identity using an X25519 key,
    as provided in a profile-A ("identifier": 1) key in SUCI-CalcInfo located in the USIM's DF-SAIP, see parameter
    5G-SUCI-CalcInfo-USIM."""
    name = '5G-eUICC-profile-a-x25519'
    service_name = 'profile-a-x25519'

class EuiccMandatoryServiceProfileB(EuiccMandatoryServiceParam):
    """eUICC Mandatory Services: profile-b-p256. The eUICC must be able to estblish a 5G identity using a P256 key, as
    provided in a profile-B ("identifier": 2) key in SUCI-CalcInfo located in the USIM's DF-SAIP, see parameter
    5G-SUCI-CalcInfo-USIM."""
    name = '5G-eUICC-profile-b-p256'
    service_name = 'profile-b-p256'

class EhplmnActive(EfUstServiceParam):
    """EF-UST service nr 71: Equivalent HPLMN."""
    service_idx = 71
    name = 'EHPLMN-active'
    value_map = { 'inactive': False, 'active': True }
    example_input = 'active'

class Ehplmn(ConfigurableParameter):
    """Equivalent HPLMN: list of PLMN in the form 001-01 or 001-001, separated by a comma.
    The usage of EHPLMN is defined in 3GPP TS 23.122.
    See also personalization.EhplmnActive."""

    name = 'EHPLMN'
    allow_chars = '0123456789-, '
    strip_chars = ' \t\r\n'
    example_input = '001-01, 002-002'
    default_source = param_source.ConstantSource

    re_plmn = re.compile(r'[0-9]{3}-[0-9]{2,3}')
    plmn_coder = PlmnAdapter(Bytes(3))

    @classmethod
    def get_typical_input_len(cls):
        return 80

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)

        plmn_list_str = [p.strip() for p in val.split(',')]
        plmn_list_str = [p for p in plmn_list_str if p]
        for plmn in plmn_list_str:
            if cls.re_plmn.fullmatch(plmn) is None:
                raise ValueError(f"Not a valid PLMN of the form 123-456: {plmn!r}")

        plmn_list_encoded = b''.join(Ehplmn.plmn_coder.build(p) for p in plmn_list_str)
        return plmn_list_encoded

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        """val must be a bytes object of length N*3, containing valid PLMNs as per plmn_encode()."""
        plmn_list_encoded = val

        for pe in pes.get_pes_for_type('opt-usim'):
            f = pe.files['ef-ehplmn']
            f.body = plmn_list_encoded
            pe.file2pe(f)

    @staticmethod
    def plmn_decode_list(plmn_bytes):
        """decode EF.EHPLMN bytes to a human readable list like ["001-01", "002-02"]."""
        if not plmn_bytes:
            return None
        if (len(plmn_bytes) % 3) != 0:
            raise ValueError(f"Invalid length for encoded PLMN list, expecting muliple of 3: {len(plmn_bytes)}")
        plmn_list_encoded = [plmn_bytes[i:i + 3] for i in range(0, len(plmn_bytes), 3)]
        empty_plmn = bytes.fromhex('ffffff')
        plmn_list_encoded = [plmn_bytes for plmn_bytes in plmn_list_encoded if plmn_bytes != empty_plmn]
        return [str(Ehplmn.plmn_coder.parse(plmn_bytes)) for plmn_bytes in plmn_list_encoded]

    @staticmethod
    def plmn_decode_list_str(plmn_bytes):
        """decode EF.EHPLMN bytes to a human readable, valid input string like "001-01, 002-02"."""
        l = Ehplmn.plmn_decode_list(plmn_bytes)
        if not l:
            return None
        return ', '.join(l)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('opt-usim'):
            try:
                f_ehmpln = pe.files.get('ef-ehplmn')
                if f_ehmpln is None:
                    continue
                plmn_list_str = cls.plmn_decode_list_str(f_ehmpln.body) or ""
                yield { cls.name: plmn_list_str }
            except (ValueError, KeyError, TypeError):
                pass

class EhplmnPiActive(EfUstServiceParam):
    """EF-UST service nr 73: EHPLMN Presentation Indication."""
    service_idx = 73
    name = 'EHPLMNPI-active'
    value_map = { 'inactive': False, 'active': True }
    example_input = 'active'

class EhplmnPi(EnumParam):
    """EHPLMN Presentation Indication:
    Tells the Mobile Equipment how to present the available EHPLMN(s).
    The usage of EHPLMN is defined in 3GPP TS 23.122.
    See also personalization.Ehplmn."""

    name = 'EHPLMNPI'
    value_map = {
        "no-preference" : "no_preference",
        "highest-prio" : "display_highest_prio_only",
        "all" : "display_all",
    }
    default_source = param_source.ConstantSource
    example_input = "no-preference"

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        """val must be one of cls.value_map.values()"""

        ef = EF_EHPLMNPI()
        body = ef.encode_bin( { "presentation_ind": val } )

        for pe in pes.get_pes_for_type('opt-usim'):
            f = pe.files['ef-ehplmnpi']
            f.body = body
            pe.file2pe(f)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('opt-usim'):
            try:
                f = pe.files.get('ef-ehplmnpi')
                if f is None:
                    continue

                ef = EF_EHPLMNPI()
                d = ef.decode_bin(f.body)
                if not d:
                    continue
                val = d.get("presentation_ind")
                if not val:
                    continue
                yield { cls.name: cls.map_val_to_name(val) }
            except (ValueError, KeyError, TypeError):
                pass

class Pnn(ConfigurableParameter):
    """PLMN Network Name as in section 10.3.4.1 of 3GPP TS 51.011.
    Enter a "Full name for network", optionally followed by a "Short name for network".
    These input values are accepted:

    - hexadecimal string of binary encoded PNN starting with the Full Name For Network IEI ('43').
    - json dict of the form '{ "full_name_for_network": "Yoyodyne, Inc.", "short_name_for_network": "Yd" }'
      where the "short_name_for_network" entry can be omitted.
    - json list of the form '[{ "full_name_for_network": "Yoyodyne Inc." }, {"short_name_for_network": "Yd" }]'
      where the "short_name_for_network" entry can be omitted.
    - a string with Full Name and Short Name separated by a semicolon (strips spaces). For example "Yoyodyne, Inc.; Yd",
      one entry per line.
    """
    name = 'PNN'
    default_source = param_source.ConstantSource
    allow_types = (str,)
    example_input = 'Yoyodyne Inc.; YDI'

    FULL_NAME = "full_name_for_network"
    SHORT_NAME = "short_name_for_network"

    @classmethod
    def get_typical_input_len(cls):
        return 80

    @staticmethod
    def parse_val(val) -> bytes|list:
        """Take various input forms and return either as [] tuples or encoded bytes."""
        if not val:
            return []

        if isinstance(val, bytearray):
            return bytes(val)

        if isinstance(val, bytes):
            return val

        if isinstance(val, str):
            val = val.strip()

            # attempt decoding as BER hexstring
            try:
                nospaces = ''.join(c for c in val if not c.isspace())
                pnn_encoded = h2b(nospaces)
                # validate BER structure
                bertlv_check_integrity(pnn_encoded)
                if pnn_encoded[0] == 0x43:
                    return pnn_encoded
            except (ValueError, TypeError):
                pass

            # attempt decoding from JSON
            pnn_tuples = None

            if val.startswith('{') or val.startswith('['):
                # parse from json dict or list
                l = None
                try:
                    l = json.loads(val)
                except json.decoder.JSONDecodeError as e:
                    raise ValueError(f"Cannot parse PNN: {e}") from e

                if not l:
                    # set to empty
                    return []

                # bring into the form [{"key": "val"}, {"key": "val"}]
                if isinstance(l, dict):
                    l = [l]
                if not isinstance(l, list):
                    raise ValueError(f"Expected a list, not {type(l)}")
                l2 = []
                for d in l:
                    if not isinstance(d, dict):
                        raise ValueError(f"Expected dict entries, not {type(d)}");
                    full_name = d.pop(Pnn.FULL_NAME, None)
                    if full_name:
                        l2.append({Pnn.FULL_NAME: full_name})
                    short_name = d.pop(Pnn.SHORT_NAME, None)
                    if short_name:
                        l2.append({Pnn.SHORT_NAME: short_name})

                    # d should now be empty, because we popped all the allowed keys.
                    if d:
                        raise ValueError(f"Cannot parse PNN: unknown value: {d!r}")

                l = l2

                # validate list structure
                i = 0
                while i < len(l):
                    item = l[i]
                    if not isinstance(item, dict):
                        raise ValueError(f"Expected dict entries, not {type(item)}");
                    if len(item) != 1 or set(item.keys()) != set((Pnn.FULL_NAME, )):
                        raise ValueError('Expected dict of {"full_name_for_network": "value"},' f" not {item!r}")
                    i += 1
                    if i >= len(l):
                        break
                    # a single SHORT_NAME can follow a FULL_NAME
                    item = l[i]
                    if isinstance(item, dict) and len(item) == 1 and set(item.keys()) == set((Pnn.SHORT_NAME,)):
                        i += 1

                return l

            # else,
            # parse from simplistic semicolon separated string
            pnn_tuples = []
            entries = val.split('\n')
            for entry in entries:
                entry = entry.strip()
                if not entry:
                    continue
                parts = entry.split(';')
                if len(parts) > 2:
                    raise ValueError(f"PNN: Only one semicolon is allowed in {val!r}")
                part_val = parts[0].strip()
                if not part_val:
                    raise ValueError("PNN: Full name for network cannot be empty")
                pnn_tuples.append({Pnn.FULL_NAME: part_val})
                if len(parts) >= 2:
                    part_val = parts[1].strip()
                    if part_val:
                        pnn_tuples.append({Pnn.SHORT_NAME: parts[1].strip()})
            return pnn_tuples

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)
        val = cls.parse_val(val)

        pnn_encoded = None
        if isinstance(val, list):
            pnn_tuples = val
            ef = EF_PNN()
            pnn_encoded = ef.encode_record_bin(pnn_tuples, 1)
        else:
            pnn_encoded = val

        assert isinstance(pnn_encoded, (bytes, bytearray))

        return pnn_encoded

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        pnn_encoded = val
        if isinstance(pnn_encoded, bytearray):
            pnn_encoded = bytes(pnn_encoded)
        if not isinstance(pnn_encoded, bytes):
            raise ValueError("Invalid value for Pnn.apply_val() -- always pass a return value of .validate_val():"
                             f" {pnn_encoded!r}")

        for pe in pes.get_pes_for_type("opt-usim"):
            f = pe.files.get("ef-pnn", None)
            if not f:
                continue
            f.body = pnn_encoded
            pe.file2pe(f)

    @classmethod
    def decode_val(cls, val: bytes):
        """decode a value as returned by cls.validate_val() to a dict."""
        assert isinstance(val, (bytes, bytearray))
        ef = EF_PNN()
        return ef.decode_record_bin(val, 1)

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type("opt-usim"):
            f = pe.files.get("ef-pnn", None)
            if not f:
                continue
            pnn = cls.decode_val(f.body)
            yield { cls.name: json.dumps(pnn) }

class PnnActive(EfUstServiceParam):
    """EF-UST service nr 45: PNN, PLMN Network Name."""
    service_idx = 45
    name = 'PNN-active'
    value_map = { 'inactive': False, 'active': True }
    example_input = 'active'

class Opl(ConfigurableParameter):
    """OPL: Operator PLMN List. A list of PLMN+LAC with an index to look up in the PNN file, starting with index 1, as
    in section 10.3.42 of 3GPP TS 51.011.

    These input values are accepted:

    - hexadecimal string of binary encoded OPL starting with the first MCC+MNC BCD value.
      The length must be a multiple of 8 octets.
    - json dict of the form { "pnn_record_id": 1, "mcc_mnc": "262-01", "lac_min": "0000", "lac_max": "fffe" }
    - json dict of the form
      { "lai": { "pnn_record_id": 1, "mcc_mnc": "262-01", "lac_min": "0000", "lac_max": "fffe" } }
    - json list of any of above dict forms: [ { ... }, { ... } ]
    - a string like "1 262-01 0 fffe" with PNN index, PLMN and optional start- and end-LAC, one entry per line.
    """
    name = 'OPL'
    default_source = param_source.ConstantSource
    allow_types = (str, list, dict, bytes, bytearray)
    example_input = "1 001-01 0000 fffe\n2 002-02"

    LAI_NAME = "lai"
    PLMN_NAME = "mcc_mnc"
    LAC_MIN_NAME = "lac_min"
    LAC_MAX_NAME = "lac_max"
    PNN_IDX_NAME = "pnn_record_id"

    @classmethod
    def get_typical_input_len(cls):
        return 240

    @staticmethod
    def parse_val(val) -> bytes|list:
        """Take various input forms and return either as [] tuples or encoded bytes."""
        if not val:
            return []

        if isinstance(val, bytearray):
            return bytes(val)

        if isinstance(val, bytes):
            return val

        def normalize_lac(val):
            if isinstance(val, (bytes, bytearray)):
                assert len(val) == 2
                return val
            if isinstance(val, str):
                val = int(val, 16)
            if isinstance(val, int):
                if val < 0 or val > 0xfffe:
                    raise ValueError(f"LAC must be in the range 0..0xfffe, not 0x{val:04x}")
                return h2b(f"{val:04x}")
            raise ValueError(f"OPL: invalid LAC value: {val!r}")

        if isinstance(val, str):
            val = val.strip()

            # attempt decoding as hexstring, multiple of 8 octets long
            try:
                # strip newlines and tabs
                nospaces = ''.join(c for c in val if not c.isspace())
                encoded = h2b(nospaces)
                l = len(encoded)
                if not l:
                    return []
                if l % 8 != 0:
                    raise ValueError("continue below")
                return encoded
            except (ValueError, TypeError):
                pass

            # attempt decoding from JSON
            opl_tuples = None

            if val.startswith('{') or val.startswith('['):
                # parse from json dict or list
                l = None
                try:
                    l = json.loads(val)
                except json.decoder.JSONDecodeError as e:
                    raise ValueError(f"Cannot parse OPL: {e}") from e

                if not l:
                    # set to empty
                    return []

                # bring into the form
                # [{ "lai": { "mcc_mnc": "262-01", "lac_min": h2b("0000"), "lac_max": h2b("fffe") }, "pnn_record_id": 1 }]
                if isinstance(l, dict):
                    l = [l]
                if not isinstance(l, list):
                    raise ValueError(f"Expected a list, not {type(l)}")
                l2 = []
                for d in l:
                    if not isinstance(d, dict):
                        raise ValueError(f"Expected dict entries, not {type(d)}");

                    plmn = None
                    lac_min = None
                    lac_max = None
                    pnn_idx = None

                    if Opl.LAI_NAME in d:
                        # the nested format
                        lai = d.pop(Opl.LAI_NAME)
                        plmn = lai.pop(Opl.PLMN_NAME)
                        lac_min = lai.pop(Opl.LAC_MIN_NAME, 0)
                        lac_max = lai.pop(Opl.LAC_MAX_NAME, 0xfffe)
                        pnn_idx = d.pop(Opl.PNN_IDX_NAME)
                        # lai should now be empty, because we popped all the allowed keys.
                        d.update(lai)
                    else:
                        # flat format
                        plmn = d.pop(Opl.PLMN_NAME)
                        lac_min = d.pop(Opl.LAC_MIN_NAME, 0)
                        lac_max = d.pop(Opl.LAC_MAX_NAME, 0xfffe)
                        pnn_idx = d.pop(Opl.PNN_IDX_NAME)

                    # d should now be empty, because we popped all the allowed keys.
                    if d:
                        raise ValueError(f"Cannot parse OPL: unknown value: {d!r}")

                    lac_min = normalize_lac(lac_min)
                    lac_max = normalize_lac(lac_max)
                    pnn_idx = int(pnn_idx)

                    if any(x is None for x in (plmn, lac_min, lac_max, pnn_idx)):
                        raise ValueError("Cannot parse OPL: there is a problem in one of"
                                         f" {plmn=!r} {lac_min=!r} {lac_max=!r} {pnn_idx=!r}")

                    l2.append({
                        Opl.LAI_NAME: {
                            Opl.PLMN_NAME: plmn,
                            Opl.LAC_MIN_NAME: lac_min,
                            Opl.LAC_MAX_NAME: lac_max,
                        },
                        Opl.PNN_IDX_NAME: pnn_idx,
                        })


                return l2

            if val and (val[0].isdigit() or val[0] in 'dD'):
                l = []
                for line in val.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split()
                    if (len(parts) not in (2, 4)
                        or not all(all(c in '0123456789abcdefABCDEF-' for c in part) for part in parts)):
                        raise ValueError("OPL: input format not understood. Invalid character or malformed structure:"
                                         f" {line!r}.")

                    pnn_idx, plmn = parts[:2]
                    lac_min = 0
                    lac_max = 0xfffe
                    if len(parts) > 2:
                        lac_min, lac_max = parts[2:]

                    try:
                        pnn_idx = int(pnn_idx)
                    except ValueError as e:
                        raise ValueError(f"OPL: PNN index must be an integer: {pnn_idx!r}") from e

                    lac_min = normalize_lac(lac_min)
                    lac_max = normalize_lac(lac_max)

                    l.append({
                        Opl.LAI_NAME: {
                            Opl.PLMN_NAME: plmn,
                            Opl.LAC_MIN_NAME: lac_min,
                            Opl.LAC_MAX_NAME: lac_max,
                        },
                        Opl.PNN_IDX_NAME: pnn_idx,
                        })
                return l

            raise ValueError(f"Cannot parse OPL, unknown format: {val!r}")

    @classmethod
    def validate_val(cls, val):
        val = super().validate_val(val)
        val = cls.parse_val(val)

        opl_encoded = None
        if isinstance(val, dict):
            val = [val]

        if isinstance(val, list):
            ef = EF_OPL()
            opl_encoded = []
            for opl_tuples in val:
                opl_encoded.append(ef.encode_record_bin(opl_tuples, 1))
            opl_encoded = b''.join(opl_encoded)

        elif isinstance(val, (bytes, bytearray)):
            opl_encoded = val

        assert isinstance(opl_encoded, (bytes, bytearray))

        return opl_encoded

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        opl_encoded = val
        if isinstance(opl_encoded, bytearray):
            opl_encoded = bytes(opl_encoded)
        if not isinstance(opl_encoded, bytes):
            raise ValueError("Invalid value for Opl.apply_val() -- always pass a return value of .validate_val():"
                             f" {opl_encoded!r}")

        for pe in pes.get_pes_for_type("opt-usim"):
            f = pe.files.get("ef-opl", None)
            if not f:
                continue
            f.body = opl_encoded
            pe.file2pe(f)

    @staticmethod
    def normalize_dict(d:dict):
        """Normalize the dict so it can be json encoded:
           convert bytes to hex strings."""
        if not d:
            return {}

        for k, v in d.items():
            if isinstance(v, dict):
                d[k] = Opl.normalize_dict(v)
            elif isinstance(v, (bytes, bytearray)):
                d[k] = b2h(v)

        return d

    @classmethod
    def decode_val(cls, val: bytes):
        """decode a value as returned by cls.validate_val() to a dict."""
        assert isinstance(val, (bytes, bytearray))
        ef = EF_OPL()
        records = len(val) // 8
        l = []
        ff = b'\xff' * 8
        for chunk in chunks(val, 8):
            if chunk == ff:
                continue
            opl = ef.decode_record_bin(chunk, 1)
            opl = Opl.normalize_dict(opl)
            l.append(opl)
        return l

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type("opt-usim"):
            f = pe.files.get("ef-opl", None)
            if not f:
                continue
            l = cls.decode_val(f.body)
            yield { cls.name: json.dumps(l) }

class OplActive(EfUstServiceParam):
    """EF-UST service nr 46: OPL, Operator PLMN List."""
    service_idx = 46
    name = 'OPL-active'
    value_map = { 'inactive': False, 'active': True }
    example_input = 'active'

class Gid1(BinaryParam):
    """Group Identifier Level 1 (3GPP TS 31.102 4.2.10), an arbitrary binary field defined by the operator."""
    name = 'GID1'
    gid_ef_name = 'ef-gid1'

    @classmethod
    def apply_val(cls, pes: ProfileElementSequence, val):
        # patch OPT-USIM/EF.GIDn
        file_replace_content(pes.get_pe_for_type('opt-usim').decoded[cls.gid_ef_name], h2b(val))

    @classmethod
    def get_values_from_pes(cls, pes: ProfileElementSequence):
        for pe in pes.get_pes_for_type('opt-usim'):
            gid_f = pe.files.get(cls.gid_ef_name, None)
            if gid_f is not None:
                yield { cls.name: b2h(gid_f.body) }

class Gid2(Gid1):
    """Group Identifier Level 2 (3GPP TS 31.102 4.2.11), an arbitrary binary field defined by the operator."""
    name = 'GID2'
    gid_ef_name = 'ef-gid2'

class Gid1Active(EfUstServiceParam):
    """EF-UST service nr 17: enable or disable GID1 (Group Identifier Level 1)."""
    service_idx = 17
    name = 'GID1-active'
    value_map = { 'inactive': False, 'active': True }
    example_input = 'inactive'

class Gid2Active(Gid1Active):
    """EF-UST service nr 18: enable or disable GID2 (Group Identifier Level 2)."""
    service_idx = 18
    name = 'GID2-active'
