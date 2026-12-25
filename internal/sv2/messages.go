package sv2

// Message is a core SV2 message. Use pointers to the structs below. U256 values
// retain wire order (little endian). A nil MinNTime is a future job. MinNTime
// corresponds to ntime_start in the spec revision pinned in testdata/sri.
type Message interface {
	fields(*codec) byte
}

// SV2 §8. The extension ID is zero for every message here. The channel bit
// also forms part of the frame type and is checked on receipt.
const (
	msgSetupConnection                  byte = 0x00
	msgSetupConnectionSuccess           byte = 0x01
	msgSetupConnectionError             byte = 0x02
	msgChannelEndpointChanged           byte = 0x03
	msgReconnect                        byte = 0x04
	msgOpenStandardMiningChannel        byte = 0x10
	msgOpenStandardMiningChannelSuccess byte = 0x11
	msgOpenMiningChannelError           byte = 0x12
	msgOpenExtendedMiningChannel        byte = 0x13
	msgOpenExtendedMiningChannelSuccess byte = 0x14
	msgNewMiningJob                     byte = 0x15
	msgUpdateChannel                    byte = 0x16
	msgUpdateChannelError               byte = 0x17
	msgCloseChannel                     byte = 0x18
	msgSetExtranoncePrefix              byte = 0x19
	msgSubmitSharesStandard             byte = 0x1a
	msgSubmitSharesExtended             byte = 0x1b
	msgSubmitSharesSuccess              byte = 0x1c
	msgSubmitSharesError                byte = 0x1d
	msgNewExtendedMiningJob             byte = 0x1f
	msgSetNewPrevHash                   byte = 0x20
	msgSetTarget                        byte = 0x21
	msgSetGroupChannel                  byte = 0x25
)

func frameExtension(id byte) uint16 {
	if id == msgChannelEndpointChanged || (id >= msgNewMiningJob && id <= msgSetTarget) {
		return 0x8000
	}
	return 0
}

func newMessage(id byte) Message {
	switch id {
	case msgSetupConnection:
		return &SetupConnection{}
	case msgSetupConnectionSuccess:
		return &SetupConnectionSuccess{}
	case msgSetupConnectionError:
		return &SetupConnectionError{}
	case msgChannelEndpointChanged:
		return &ChannelEndpointChanged{}
	case msgReconnect:
		return &Reconnect{}
	case msgOpenStandardMiningChannel:
		return &OpenStandardMiningChannel{}
	case msgOpenStandardMiningChannelSuccess:
		return &OpenStandardMiningChannelSuccess{}
	case msgOpenMiningChannelError:
		return &OpenMiningChannelError{}
	case msgOpenExtendedMiningChannel:
		return &OpenExtendedMiningChannel{}
	case msgOpenExtendedMiningChannelSuccess:
		return &OpenExtendedMiningChannelSuccess{}
	case msgNewMiningJob:
		return &NewMiningJob{}
	case msgUpdateChannel:
		return &UpdateChannel{}
	case msgUpdateChannelError:
		return &UpdateChannelError{}
	case msgCloseChannel:
		return &CloseChannel{}
	case msgSetExtranoncePrefix:
		return &SetExtranoncePrefix{}
	case msgSubmitSharesStandard:
		return &SubmitSharesStandard{}
	case msgSubmitSharesExtended:
		return &SubmitSharesExtended{}
	case msgSubmitSharesSuccess:
		return &SubmitSharesSuccess{}
	case msgSubmitSharesError:
		return &SubmitSharesError{}
	case msgNewExtendedMiningJob:
		return &NewExtendedMiningJob{}
	case msgSetNewPrevHash:
		return &SetNewPrevHash{}
	case msgSetTarget:
		return &SetTarget{}
	case msgSetGroupChannel:
		return &SetGroupChannel{}
	}
	return nil
}

// Each fields method defines the wire order for both encoding and decoding.
type SetupConnection struct {
	Protocol        byte
	MinVersion      uint16
	MaxVersion      uint16
	Flags           uint32
	EndpointHost    string
	EndpointPort    uint16
	Vendor          string
	HardwareVersion string
	Firmware        string
	DeviceID        string
}

func (m *SetupConnection) fields(c *codec) byte {
	c.u8(&m.Protocol)
	c.u16(&m.MinVersion)
	c.u16(&m.MaxVersion)
	c.u32(&m.Flags)
	c.str(&m.EndpointHost)
	c.u16(&m.EndpointPort)
	c.str(&m.Vendor)
	c.str(&m.HardwareVersion)
	c.str(&m.Firmware)
	c.str(&m.DeviceID)
	return msgSetupConnection
}

type SetupConnectionSuccess struct {
	UsedVersion uint16
	Flags       uint32
}

func (m *SetupConnectionSuccess) fields(c *codec) byte {
	c.u16(&m.UsedVersion)
	c.u32(&m.Flags)
	return msgSetupConnectionSuccess
}

type SetupConnectionError struct {
	Flags     uint32
	ErrorCode string
}

func (m *SetupConnectionError) fields(c *codec) byte {
	c.u32(&m.Flags)
	c.str(&m.ErrorCode)
	return msgSetupConnectionError
}

type ChannelEndpointChanged struct {
	ChannelID uint32
}

func (m *ChannelEndpointChanged) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	return msgChannelEndpointChanged
}

type Reconnect struct {
	NewHost string
	NewPort uint16
}

func (m *Reconnect) fields(c *codec) byte {
	c.str(&m.NewHost)
	c.u16(&m.NewPort)
	return msgReconnect
}

type OpenStandardMiningChannel struct {
	RequestID       uint32
	UserIdentity    string
	NominalHashRate float32
	MaxTarget       [32]byte
}

func (m *OpenStandardMiningChannel) fields(c *codec) byte {
	c.u32(&m.RequestID)
	c.str(&m.UserIdentity)
	c.f32(&m.NominalHashRate)
	c.hash(&m.MaxTarget)
	return msgOpenStandardMiningChannel
}

type OpenStandardMiningChannelSuccess struct {
	RequestID        uint32
	ChannelID        uint32
	Target           [32]byte
	ExtranoncePrefix []byte
	GroupChannelID   uint32
}

func (m *OpenStandardMiningChannelSuccess) fields(c *codec) byte {
	c.u32(&m.RequestID)
	c.u32(&m.ChannelID)
	c.hash(&m.Target)
	c.blob(&m.ExtranoncePrefix, 32)
	c.u32(&m.GroupChannelID)
	return msgOpenStandardMiningChannelSuccess
}

type OpenMiningChannelError struct {
	RequestID uint32
	ErrorCode string
}

func (m *OpenMiningChannelError) fields(c *codec) byte {
	c.u32(&m.RequestID)
	c.str(&m.ErrorCode)
	return msgOpenMiningChannelError
}

type OpenExtendedMiningChannel struct {
	RequestID         uint32
	UserIdentity      string
	NominalHashRate   float32
	MaxTarget         [32]byte
	MinExtranonceSize uint16
}

func (m *OpenExtendedMiningChannel) fields(c *codec) byte {
	c.u32(&m.RequestID)
	c.str(&m.UserIdentity)
	c.f32(&m.NominalHashRate)
	c.hash(&m.MaxTarget)
	c.u16(&m.MinExtranonceSize)
	return msgOpenExtendedMiningChannel
}

type OpenExtendedMiningChannelSuccess struct {
	RequestID        uint32
	ChannelID        uint32
	Target           [32]byte
	ExtranonceSize   uint16
	ExtranoncePrefix []byte
	GroupChannelID   uint32
}

func (m *OpenExtendedMiningChannelSuccess) fields(c *codec) byte {
	c.u32(&m.RequestID)
	c.u32(&m.ChannelID)
	c.hash(&m.Target)
	c.u16(&m.ExtranonceSize)
	c.blob(&m.ExtranoncePrefix, 32)
	c.u32(&m.GroupChannelID)
	return msgOpenExtendedMiningChannelSuccess
}

type NewMiningJob struct {
	ChannelID  uint32
	JobID      uint32
	MinNTime   *uint32
	Version    uint32
	MerkleRoot [32]byte
}

func (m *NewMiningJob) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.JobID)
	c.option(&m.MinNTime)
	c.u32(&m.Version)
	c.hash(&m.MerkleRoot)
	return msgNewMiningJob
}

type UpdateChannel struct {
	ChannelID       uint32
	NominalHashRate float32
	MaxTarget       [32]byte
}

func (m *UpdateChannel) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.f32(&m.NominalHashRate)
	c.hash(&m.MaxTarget)
	return msgUpdateChannel
}

type UpdateChannelError struct {
	ChannelID uint32
	ErrorCode string
}

func (m *UpdateChannelError) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.str(&m.ErrorCode)
	return msgUpdateChannelError
}

type CloseChannel struct {
	ChannelID  uint32
	ReasonCode string
}

func (m *CloseChannel) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.str(&m.ReasonCode)
	return msgCloseChannel
}

type SetExtranoncePrefix struct {
	ChannelID        uint32
	ExtranoncePrefix []byte
}

func (m *SetExtranoncePrefix) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.blob(&m.ExtranoncePrefix, 32)
	return msgSetExtranoncePrefix
}

type SubmitSharesStandard struct {
	ChannelID      uint32
	SequenceNumber uint32
	JobID          uint32
	Nonce          uint32
	NTime          uint32
	Version        uint32
}

func (m *SubmitSharesStandard) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.SequenceNumber)
	c.u32(&m.JobID)
	c.u32(&m.Nonce)
	c.u32(&m.NTime)
	c.u32(&m.Version)
	return msgSubmitSharesStandard
}

type SubmitSharesExtended struct {
	ChannelID      uint32
	SequenceNumber uint32
	JobID          uint32
	Nonce          uint32
	NTime          uint32
	Version        uint32
	Extranonce     []byte
}

func (m *SubmitSharesExtended) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.SequenceNumber)
	c.u32(&m.JobID)
	c.u32(&m.Nonce)
	c.u32(&m.NTime)
	c.u32(&m.Version)
	c.blob(&m.Extranonce, 32)
	return msgSubmitSharesExtended
}

type SubmitSharesSuccess struct {
	ChannelID               uint32
	LastSequenceNumber      uint32
	NewSubmitsAcceptedCount uint32
	NewSharesSum            uint64
}

func (m *SubmitSharesSuccess) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.LastSequenceNumber)
	c.u32(&m.NewSubmitsAcceptedCount)
	c.u64(&m.NewSharesSum)
	return msgSubmitSharesSuccess
}

type SubmitSharesError struct {
	ChannelID      uint32
	SequenceNumber uint32
	ErrorCode      string
}

func (m *SubmitSharesError) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.SequenceNumber)
	c.str(&m.ErrorCode)
	return msgSubmitSharesError
}

type NewExtendedMiningJob struct {
	ChannelID             uint32
	JobID                 uint32
	MinNTime              *uint32
	Version               uint32
	VersionRollingAllowed bool
	MerklePath            [][32]byte
	CoinbaseTxPrefix      []byte
	CoinbaseTxSuffix      []byte
}

func (m *NewExtendedMiningJob) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.JobID)
	c.option(&m.MinNTime)
	c.u32(&m.Version)
	c.flag(&m.VersionRollingAllowed)
	c.hashes(&m.MerklePath)
	c.blob(&m.CoinbaseTxPrefix, 65535)
	c.blob(&m.CoinbaseTxSuffix, 65535)
	return msgNewExtendedMiningJob
}

type SetNewPrevHash struct {
	ChannelID uint32
	JobID     uint32
	PrevHash  [32]byte
	MinNTime  uint32
	NBits     uint32
}

func (m *SetNewPrevHash) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.u32(&m.JobID)
	c.hash(&m.PrevHash)
	c.u32(&m.MinNTime)
	c.u32(&m.NBits)
	return msgSetNewPrevHash
}

type SetTarget struct {
	ChannelID uint32
	Target    [32]byte
}

func (m *SetTarget) fields(c *codec) byte {
	c.u32(&m.ChannelID)
	c.hash(&m.Target)
	return msgSetTarget
}

type SetGroupChannel struct {
	GroupChannelID uint32
	ChannelIDs     []uint32
}

func (m *SetGroupChannel) fields(c *codec) byte {
	c.u32(&m.GroupChannelID)
	c.ids(&m.ChannelIDs)
	return msgSetGroupChannel
}
