"""WSP (Windows Search Protocol) packet builders.

Bundled from RedTeam Pentesting's wspcoerce to remove the external git
dependency.  All credit for the packet implementation goes to:

    RedTeam Pentesting GmbH
    kontakt@redteam-pentesting.de
    https://www.redteam-pentesting.de/
    https://github.com/RedTeamPentesting/wspcoerce

Only CPMConnectIn, CPMCreateQueryIn, and CPMDisconnect are used by impel;
the rest of the module is included unchanged for completeness.
"""

# --- constants ---------------------------------------------------------------

from enum import IntEnum
import struct
import uuid
from dataclasses import dataclass, field
from typing import List, Any

WSP_DEFAULT_LCID = 0x00000409
MAX_ROW_BUFF_SIZE = 0x0004000

DBPROPSET_FSCIFRMWRK_EXT    = uuid.UUID("A9BD1526-6A80-11D0-8C9D-0020AF1D740E")
DBPROPSET_QUERYEXT           = uuid.UUID("A7AC77ED-F8D7-11CE-A798-0020F8008025")
DBPROPSET_CIFRMWRKCORE_EXT   = uuid.UUID("AFAFACA5-B5D1-11D0-8C62-00C04FC2DB8D")
DBPROPSET_MSIDXS_ROWSETEXT   = uuid.UUID("AA6EE6B0-E828-11D0-B23E-00AA0047FC01")
NULL_UUID = uuid.UUID("00000000-0000-0000-0000-000000000000")
ONE_UUID  = uuid.UUID("00000000-0001-0000-0000-000000000000")

DB_NULL_HCHAPTER = 0x00000000
DBBMK_FIRST      = 0xFFFFFFFC
DBBMK_LAST       = 0xFFFFFFFD

DBPROP_CI_CATALOG_NAME           = 0x00000002
DBPROP_CI_INCLUDE_SCOPES         = 0x00000003
DBPROP_CI_SCOPE_FLAGS            = 0x00000004
DBPROP_CI_QUERY_TYPE             = 0x00000007
DBPROP_GENERICOPTIONS_STRING     = 0x00000006
DBPROP_USECONTENTINDEX           = 0x00000002
DBPROP_IGNORENOISEONLYCLAUSES    = 0x00000005
DBPROP_DEFERCATALOGVERIFICATION  = 0x00000008
DBPROP_IGNORESBRI                = 0x0000000E
DBPROP_GENERATEPARSETREE         = 0x0000000A
DBPROP_FREETEXTANYTERM           = 0x0000000C
DBPROP_FREETEXTUSESTEMMING       = 0x0000000D

DBPROP_DEFERNONINDEXEDTRIMMING   = 0x00000003
DBPROP_USEEXTENDEDDBTYPES        = 0x00000004
DBPROP_FIRSTROWS                 = 0x00000007
DBPROP_ENABLEROWSETEVENTS        = 0x00000010

MSIDXSPROP_ROWSETQUERYSTATUS     = 0x02
MSIDXSPROP_COMMAND_LOCALE_STRING = 0x03
MSIDXSPROP_QUERY_RESTRICTION     = 0x04
MSIDXSPROP_PARSE_TREE            = 0x05
MSIDXSPROP_MAX_RANK              = 0x06
MSIDXSPROP_RESULTS_FOUND         = 0x07

QUERY_DEEP         = 0x01
QUERY_VIRTUAL_PATH = 0x02
CINORMAL           = 0x00000000

DBPROP_MACHINE      = 0x00000002
DBPROP_CLIENT_CLSID = 0x00000003

STAT_BUSY                    = 0x00000000
STAT_ERROR                   = 0x00000001
STAT_DONE                    = 0x00000002
STAT_REFRESH                 = 0x00000003
STAT_NOISE_WORDS             = 0x00000010
STAT_CONTENT_OUT_OF_DATE     = 0x00000020
STAT_CONTENT_QUERY_INCOMPLETE= 0x00000080
STAT_TIME_LIMIT_EXCEEDED     = 0x00000100

SINGLE_ITEM = 1


class WspMessageType(IntEnum):
    CPMCONNECT             = 0x000000C8
    CPMDISCONNECT          = 0x000000C9
    CPMCREATEQUERY         = 0x000000CA
    CPMFREECURSOR          = 0x000000CB
    CPMGETROWS             = 0x000000CC
    CPMRATIOFINISHED       = 0x000000CD
    CPMCOMPAREBMK         = 0x000000CE
    CPMGETAPPROXIMATEPOSITION = 0x000000CF
    CPMSETBINDINGSIN       = 0x000000D0
    CPMGETNOTIFY           = 0x000000D1
    CPMSENDNOTIFYOUT       = 0x000000D2
    CPMGETQUERYSTATUS      = 0x000000D7
    CPMCISTATEOUT          = 0x000000D9
    CPMFETCHVALUE          = 0x000000E4
    CPMGETQUERYSTATUSEX    = 0x000000E7
    CPMRESTARTPOSITIONIN   = 0x000000E8
    CPMSETCATSTATEIN       = 0x000000EC
    CPMGETROWSETNOTIFY     = 0x000000F1
    CPMFINDINDICES         = 0x000000F2
    CPMSETSCOPEPRIORITIZATION = 0x000000F3
    CPMGETSCOPESTATISTICS  = 0x000000F4


class CDbColId_eKind_Values(IntEnum):
    DBKIND_GUID_NAME   = 0x00000000
    DBKIND_GUID_PROPID = 0x00000001


PRSPEC_LPWSTR = 0x00000000
PRSPEC_PROPID = 0x00000001


class CBaseStorageVariant_vType_Values(IntEnum):
    VT_EMPTY            = 0x0000
    VT_NULL             = 0x0001
    VT_I2               = 0x0002
    VT_I4               = 0x0003
    VT_R4               = 0x0004
    VT_R8               = 0x0005
    VT_CY               = 0x0006
    VT_DATE             = 0x0007
    VT_BSTR             = 0x0008
    VT_I1               = 0x0010
    VT_UI1              = 0x0011
    VT_UI2              = 0x0012
    VT_UI4              = 0x0013
    VT_I8               = 0x0014
    VT_UI8              = 0x0015
    VT_INT              = 0x0016
    VT_UINT             = 0x0017
    VT_ERROR            = 0x000A
    VT_BOOL             = 0x000B
    VT_VARIANT          = 0x000C
    VT_DECIMAL          = 0x000E
    VT_FILETIME         = 0x0040
    VT_BLOB             = 0x0041
    VT_BLOB_OBJECT      = 0x0046
    VT_CLSID            = 0x0048
    VT_LPSTR            = 0x001E
    VT_LPWSTR           = 0x001F
    VT_COMPRESSED_LPWSTR= 0x0023
    VT_VECTOR           = 0x1000
    VT_ARRAY            = 0x2000


RTNONE          = 0x00000000
RTAND           = 0x00000001
RTOR            = 0x00000002
RTNOT           = 0x00000003
RTCONTENT       = 0x00000004
RTPROPERTY      = 0x00000005
RTPROXIMITY     = 0x00000006
RTVECTOR        = 0x00000007
RTNATLANGUAGE   = 0x00000008
RTSCOPE         = 0x00000009
RTREUSEWHERE    = 0x00000011
RTINTERNALPROP  = 0x00FFFFFA
RTPHRASE        = 0x00FFFFFD
RTCOERCE_ADD    = 0x0000000A
RTCOERCE_MULTIPLY = 0x0000000B
RTCOERCE_ABSOLUTE = 0x0000000C
RTPROB          = 0x0000000D
RTFEEDBACK      = 0x0000000E
RTRELDOC        = 0x0000000F

EROWSEEKNONE        = 0x00000000
EROWSEEKNEXT        = 0x00000001
EROWSEEKRAT         = 0x00000002
EROWSEEKATRATIO     = 0x00000003
EROWSEEKBYBOOKMARK  = 0x00000004

WINDOWS_7    = 0x00000700
WINDOWS_2008 = 0x00010700

PRLT     = 0x00000000
PRLE     = 0x00000001
PRGT     = 0x00000002
PRGE     = 0x00000003
PREQ     = 0x00000004
PRNE     = 0x00000005
PRRE     = 0x00000006
PRALLBITS= 0x00000007
PRSOMEBITS=0x00000008
PRALL    = 0x00000100
PRANY    = 0x00000200

XOR_CONST   = 0x59533959
E_UNEXPECTED= 0x8000FFFF
WIN_UPDATE_ERR = 0x80070003


# --- packet builders ---------------------------------------------------------

def AlignWrite(buffer: bytearray, alignment: int):
    while len(buffer) % alignment != 0:
        buffer.extend(b"\x00")


def AddAlign(buffer: bytearray, t: bytes, alignment: int):
    AlignWrite(buffer, alignment)
    buffer.extend(t)


def CalculateChecksum(buffer: bytes, _msg: int):
    checksum = sum(
        int.from_bytes(buffer[i: i + 4], "little") for i in range(0, len(buffer), 4)
    )
    checksum ^= XOR_CONST
    checksum -= _msg
    return checksum & 0xFFFFFFFF


@dataclass
class WspMessageHeader:
    _msg: WspMessageType
    _status: int = 0
    _ulChecksum: int = 0
    _ulReserved2: int = 0

    def to_bytes(self) -> bytes:
        return struct.pack(
            "<IIII", self._msg, self._status, self._ulChecksum, self._ulReserved2
        )


@dataclass
class PropSpec:
    guid: uuid.UUID
    ulKind: int
    propid: int

    def to_bytes(self, buffer: bytearray):
        AddAlign(buffer, self.guid.bytes_le, 8)
        buffer.extend(struct.pack("<II", self.ulKind, self.propid))


@dataclass
class CColumnSet:
    indexes: List[int] = field(default_factory=list)

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", len(self.indexes)))
        for i in self.indexes:
            buffer.extend(struct.pack("<I", i))


@dataclass
class CDbColId:
    eKind: CDbColId_eKind_Values = CDbColId_eKind_Values.DBKIND_GUID_PROPID
    GUID: uuid.UUID = field(default_factory=lambda: NULL_UUID)
    ulId: int = 0
    vString: str = ""

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", self.eKind))
        AddAlign(buffer, self.GUID.bytes_le, 8)
        buffer.extend(struct.pack("<I", self.ulId))


@dataclass
class VT_BSTR:
    _string: str

    def to_bytes(self, buffer: bytearray):
        str_bytes = (self._string + "\0").encode("utf-16le")
        buffer.extend(struct.pack("<I", len(str_bytes)))
        buffer.extend(str_bytes)


@dataclass
class VT_LPWSTR:
    _string: str

    def to_bytes(self, buffer: bytearray):
        if len(self._string) == 0:
            buffer.extend(struct.pack("<I", 0))
        else:
            str_bytes = (self._string + "\0").encode("utf-16le")
            buffer.extend(struct.pack("<I", len(self._string) + 1))
            buffer.extend(str_bytes)


def vType_to_bytes(vType, vValue, buffer: bytearray):
    if vType == CBaseStorageVariant_vType_Values.VT_I4:
        buffer.extend(struct.pack("<i", vValue))
    elif vType == CBaseStorageVariant_vType_Values.VT_UI4:
        buffer.extend(struct.pack("<I", vValue))
    elif vType == CBaseStorageVariant_vType_Values.VT_BOOL:
        buffer.extend(struct.pack("<H", 0xFFFF if vValue else 0))
    elif vType == CBaseStorageVariant_vType_Values.VT_BSTR:
        vValue.to_bytes(buffer)
    elif vType == CBaseStorageVariant_vType_Values.VT_LPWSTR:
        vValue.to_bytes(buffer)
    else:
        raise NotImplementedError(f"vType 0x{vType:04X} not implemented")


@dataclass
class CBaseStorageVariant:
    vType: int
    vValue: Any
    vData1: int = 0
    vData2: int = 0

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<H", self.vType))
        buffer.extend(struct.pack("<B", self.vData1))
        buffer.extend(struct.pack("<B", self.vData2))
        vType_to_bytes(self.vType, self.vValue, buffer)


@dataclass
class CProp:
    DBPROPID: int
    vValue: CBaseStorageVariant
    DBPROPOPTIONS: int = 0
    DBPROPSTATUS: int = 0
    colid: CDbColId = field(default_factory=CDbColId)

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", self.DBPROPID))
        buffer.extend(struct.pack("<I", self.DBPROPOPTIONS))
        buffer.extend(struct.pack("<I", self.DBPROPSTATUS))
        self.colid.to_bytes(buffer)
        self.vValue.to_bytes(buffer)


@dataclass
class CPropSet:
    guidPropertySet: uuid.UUID
    aProps: List[CProp] = field(default_factory=list)

    def to_bytes(self, buffer: bytearray):
        buffer.extend(self.guidPropertySet.bytes_le)
        AddAlign(buffer, struct.pack("<I", len(self.aProps)), 4)
        for prop in self.aProps:
            AlignWrite(buffer, 4)
            prop.to_bytes(buffer)


@dataclass
class CPropertyRestriction:
    relop: int
    Property: PropSpec
    prval: str
    lcid: int = WSP_DEFAULT_LCID

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", self.relop))
        self.Property.to_bytes(buffer)
        AlignWrite(buffer, 4)
        buffer.extend(struct.pack("<I", 0x1F))  # VT_LPWSTR
        str_bytes = (self.prval + "\0").encode("utf-16le")
        buffer.extend(struct.pack("<I", len(str_bytes) // 2))
        buffer.extend(str_bytes)
        AddAlign(buffer, struct.pack("<I", self.lcid), 4)


@dataclass
class CRestriction:
    ulType: int = 0
    Weight: int = 0
    Restriction: Any = None

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", self.ulType))
        buffer.extend(struct.pack("<I", self.Weight))
        if self.Restriction is not None:
            self.Restriction.to_bytes(buffer)


@dataclass
class CRestrictionArray:
    restrictions: List[CRestriction] = field(default_factory=list)

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<B", len(self.restrictions)))
        buffer.extend(struct.pack("<B", 1 if self.restrictions else 0))
        AlignWrite(buffer, 4)
        for r in self.restrictions:
            r.to_bytes(buffer)


@dataclass
class CRowsetProperties:
    uBooleanOptions: int = 0x00000001
    ulMaxOpenRows: int = 0
    ulMemUsage: int = 0
    cMaxResults: int = 10
    cCmdTimeout: int = 30

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack(
            "<IIIII",
            self.uBooleanOptions, self.ulMaxOpenRows,
            self.ulMemUsage, self.cMaxResults, self.cCmdTimeout,
        ))


@dataclass
class CPidMapper:
    PropSpecs: List[PropSpec] = field(default_factory=list)

    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", len(self.PropSpecs)))
        for p in self.PropSpecs:
            p.to_bytes(buffer)


@dataclass
class CColumnGroupArray:
    def to_bytes(self, buffer: bytearray):
        buffer.extend(struct.pack("<I", 0))


# ---------------------------------------------------------------------------
# The three message types impel actually uses
# ---------------------------------------------------------------------------

@dataclass
class CPMConnectIn:
    MachineName: str
    UserName: str
    _iClientVersion: int = WINDOWS_2008
    _fClientIsRemote: int = 0x00000001

    def _extpropset(self) -> CPropSet:
        return CPropSet(
            DBPROPSET_FSCIFRMWRK_EXT,
            [CProp(
                DBPROPID=DBPROP_CI_CATALOG_NAME,
                vValue=CBaseStorageVariant(
                    vType=CBaseStorageVariant_vType_Values.VT_BSTR,
                    vValue=VT_BSTR("Windows\\SYSTEMINDEX"),
                ),
            )],
        )

    def to_bytes(self) -> bytes:
        header = WspMessageHeader(_msg=WspMessageType.CPMCONNECT)
        body = self._body()
        header._ulChecksum = CalculateChecksum(body, WspMessageType.CPMCONNECT)
        return header.to_bytes() + body

    def _body(self) -> bytes:
        buf = bytearray()
        buf.extend(struct.pack("<I", self._iClientVersion))
        buf.extend(struct.pack("<I", self._fClientIsRemote))

        blob1 = bytearray()
        blob1.extend(struct.pack("<I", 0))          # no default propsets
        buf.extend(struct.pack("<I", len(blob1)))

        blob2 = bytearray()
        AddAlign(blob2, struct.pack("<I", 1), 8)    # 1 extended propset
        self._extpropset().to_bytes(blob2)

        AddAlign(buf, struct.pack("<I", len(blob2)), 8)
        buf.extend(bytes(12))

        buf.extend((self.MachineName + "\0").encode("utf-16le"))
        buf.extend((self.UserName + "\0").encode("utf-16le"))
        AlignWrite(buf, 8)
        buf.extend(blob1)
        AlignWrite(buf, 8)
        buf.extend(blob2)
        buf.extend(bytes(4))
        return bytes(buf)


@dataclass
class CPMCreateQueryIn:
    target_uri: str

    def to_bytes(self) -> bytes:
        header = WspMessageHeader(_msg=WspMessageType.CPMCREATEQUERY)
        body = self._body()
        header._ulChecksum = CalculateChecksum(body, WspMessageType.CPMCREATEQUERY)
        return header.to_bytes() + body

    def _body(self) -> bytes:
        buf = bytearray()
        buf.extend(struct.pack("<I", 0))            # size placeholder

        buf.append(0x01)                            # CColumnSetPresent
        AlignWrite(buf, 4)
        CColumnSet().to_bytes(buf)

        buf.append(0x01)                            # CRestrictionPresent
        CRestrictionArray(restrictions=[
            CRestriction(
                ulType=RTPROPERTY,
                Weight=1000,
                Restriction=CPropertyRestriction(
                    relop=PREQ,
                    Property=PropSpec(
                        guid=uuid.UUID("b725f130-47ef-101a-a5f1-02608c9eebac"),
                        ulKind=PRSPEC_PROPID,
                        propid=0x16,
                    ),
                    prval=self.target_uri,
                ),
            )
        ]).to_bytes(buf)

        buf.append(0x00)                            # CSortSetPresent
        buf.append(0x00)                            # CCategorizationSetPresent
        AlignWrite(buf, 4)

        CRowsetProperties().to_bytes(buf)
        CPidMapper(PropSpecs=[
            PropSpec(guid=NULL_UUID, ulKind=PRSPEC_PROPID, propid=0x16)
        ]).to_bytes(buf)
        CColumnGroupArray().to_bytes(buf)
        buf.extend(struct.pack("<I", WSP_DEFAULT_LCID))

        # patch size
        buf[0:4] = struct.pack("<I", len(buf))
        return bytes(buf)


@dataclass
class CPMDisconnect:
    def to_bytes(self) -> bytes:
        header = WspMessageHeader(_msg=WspMessageType.CPMDISCONNECT)
        header._ulChecksum = CalculateChecksum(b"", WspMessageType.CPMDISCONNECT)
        return header.to_bytes()
