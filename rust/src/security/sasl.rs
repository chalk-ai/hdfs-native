use bytes::{Buf, BufMut, Bytes, BytesMut};
use cipher::{KeyIvInit, StreamCipher};
use log::debug;
use prost::Message;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::io::BufReader;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream},
    net::TcpStream,
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
};

use super::user::BlockTokenIdentifier;
use crate::common::config::{
    Configuration, IPC_CLIENT_FALLBACK_TO_SIMPLE_AUTH_ALLOWED, ResponseLengthLimit,
};
use crate::proto::hdfs::{CipherOptionProto, CipherSuiteProto, DataEncryptionKeyProto};
use crate::proto::{
    common::{
        RpcKindProto, RpcRequestHeaderProto, RpcResponseHeaderProto, RpcSaslProto, TokenProto,
        rpc_response_header_proto::RpcStatusProto,
        rpc_sasl_proto::{SaslAuth, SaslState},
    },
    hdfs::{
        DataTransferEncryptorMessageProto, DatanodeIdProto, HandshakeSecretProto,
        data_transfer_encryptor_message_proto::DataTransferEncryptorStatus,
    },
};
use crate::security::digest::DigestSaslSession;
use crate::{HdfsError, Result};

use super::gssapi::GssapiSession;
use super::user::{Token, User, UserInfo};

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type Aes192Ctr = ctr::Ctr128BE<aes::Aes192>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

const SASL_CALL_ID: i32 = -33;
const SASL_TRANSFER_MAGIC_NUMBER: i32 = 0xDEADBEEFu32 as i32;
const HDFS_DELEGATION_TOKEN: &str = "HDFS_DELEGATION_TOKEN";

pub(crate) enum AuthMethod {
    Simple,
    Kerberos,
    Token,
}
impl AuthMethod {
    fn parse(method: &str) -> Option<Self> {
        match method {
            "SIMPLE" => Some(Self::Simple),
            "KERBEROS" => Some(Self::Kerberos),
            "TOKEN" => Some(Self::Token),
            _ => None,
        }
    }
}

pub(crate) trait SaslSession: Send + Sync {
    fn step(&mut self, token: Option<&[u8]>) -> Result<(Vec<u8>, bool)>;

    fn has_security_layer(&self) -> bool;

    fn encode(&mut self, buf: &[u8]) -> Result<Vec<u8>>;

    fn decode(&mut self, buf: &[u8]) -> Result<Vec<u8>>;

    fn get_user_info(&self) -> Result<UserInfo>;
}

pub(crate) async fn negotiate_sasl_session(
    stream: TcpStream,
    service: &str,
    config: &Configuration,
) -> Result<(UserInfo, SaslReader, SaslWriter)> {
    let (reader, writer) = stream.into_split();
    let reader = SaslReader::new(reader, config.response_length_limit()?);
    let writer = SaslWriter::new(writer);

    if !config.security_enabled() {
        return Ok((User::get_simple_user(), reader, writer));
    }

    negotiate_sasl(
        reader,
        writer,
        config.fallback_to_simple_auth_allowed(),
        |auths| {
            let user = User::get();
            select_method(auths, user.get_token(HDFS_DELEGATION_TOKEN, service))
        },
    )
    .await
}

async fn negotiate_sasl(
    mut reader: SaslReader,
    mut writer: SaslWriter,
    allow_simple_fallback: bool,
    select_method: impl Fn(&[SaslAuth]) -> Result<(SaslAuth, Box<dyn SaslSession>)>,
) -> Result<(UserInfo, SaslReader, SaslWriter)> {
    writer
        .send_sasl_message(&RpcSaslProto {
            state: SaslState::Negotiate as i32,
            ..Default::default()
        })
        .await?;

    let mut session: Option<Box<dyn SaslSession>> = None;
    let session = loop {
        let message = reader.read_response().await?;
        let state = SaslState::try_from(message.state)
            .map_err(|_| HdfsError::SASLError("Invalid SASL negotiation state".to_string()))?;
        debug!("Handling SASL state {state:?}");
        let response = match state {
            SaslState::Negotiate => {
                if session.is_some() {
                    return Err(HdfsError::SASLError(
                        "Repeated SASL negotiation after mechanism selection".to_string(),
                    ));
                }
                let (mut selected_auth, mut selected_session) = match select_method(&message.auths)
                {
                    Ok(selected) => selected,
                    Err(HdfsError::NoSASLMechanism) => {
                        let mut simple_auth = message
                            .auths
                            .into_iter()
                            .find(|auth| {
                                matches!(AuthMethod::parse(&auth.method), Some(AuthMethod::Simple))
                            })
                            .ok_or(HdfsError::NoSASLMechanism)?;
                        if message.token.is_some_and(|token| !token.is_empty())
                            || simple_auth
                                .challenge
                                .as_ref()
                                .is_some_and(|token| !token.is_empty())
                        {
                            return Err(HdfsError::SASLError(
                                "Unexpected SASL token during SIMPLE negotiation".to_string(),
                            ));
                        }
                        check_simple_fallback(allow_simple_fallback)?;
                        simple_auth.challenge = None;
                        writer
                            .send_sasl_message(&RpcSaslProto {
                                state: SaslState::Initiate as i32,
                                auths: vec![simple_auth],
                                ..Default::default()
                            })
                            .await?;
                        return Ok((User::get_simple_user(), reader, writer));
                    }
                    Err(err) => return Err(err),
                };
                let (token, finished) =
                    selected_session.step(selected_auth.challenge.as_deref())?;
                if finished {
                    return Err(HdfsError::SASLError(
                        "SASL negotiation finished too soon".to_string(),
                    ));
                }
                session = Some(selected_session);
                selected_auth.challenge = None;

                RpcSaslProto {
                    state: SaslState::Initiate as i32,
                    auths: vec![selected_auth],
                    token: Some(token),
                    ..Default::default()
                }
            }
            SaslState::Challenge => {
                let (token, _) = session
                    .as_mut()
                    .ok_or_else(|| {
                        HdfsError::SASLError(
                            "SASL challenge before mechanism selection".to_string(),
                        )
                    })?
                    .step(message.token.as_deref())?;

                RpcSaslProto {
                    state: SaslState::Response as i32,
                    token: Some(token),
                    ..Default::default()
                }
            }
            SaslState::Success => {
                let Some(mut session) = session else {
                    if !message.auths.is_empty()
                        || message.token.is_some_and(|token| !token.is_empty())
                    {
                        return Err(HdfsError::SASLError(
                            "Invalid SASL success before mechanism selection".to_string(),
                        ));
                    }
                    check_simple_fallback(allow_simple_fallback)?;
                    return Ok((User::get_simple_user(), reader, writer));
                };
                if let Some(token) = message.token.as_deref() {
                    let (_, finished) = session.step(Some(token))?;
                    if !finished {
                        return Err(HdfsError::SASLError(
                            "Client not finished after server success".to_string(),
                        ));
                    }
                }
                break session;
            }
            _ => {
                return Err(HdfsError::SASLError(
                    "Unexpected SASL negotiation state".to_string(),
                ));
            }
        };

        writer.send_sasl_message(&response).await?;
    };

    // A server success cannot replace completed client authentication.
    let user_info = session.get_user_info()?;
    let session = session
        .has_security_layer()
        .then(|| Arc::new(Mutex::new(session)));

    if let Some(session) = session {
        reader.set_session(Arc::clone(&session));
        writer.set_session(session);
    }
    Ok((user_info, reader, writer))
}

fn check_simple_fallback(allowed: bool) -> Result<()> {
    if allowed {
        Ok(())
    } else {
        Err(HdfsError::SASLError(format!(
            "The NameNode requested SIMPLE authentication. Set {IPC_CLIENT_FALLBACK_TO_SIMPLE_AUTH_ALLOWED}=true to allow fallback"
        )))
    }
}

fn select_method(
    auths: &[SaslAuth],
    delegation_token: Option<&Token>,
) -> Result<(SaslAuth, Box<dyn SaslSession>)> {
    for auth in auths {
        match (AuthMethod::parse(&auth.method), delegation_token) {
            (Some(AuthMethod::Kerberos), _) => {
                let session = GssapiSession::new(auth.protocol(), auth.server_id())?;
                return Ok((auth.clone(), Box::new(session)));
            }
            (Some(AuthMethod::Token), Some(token)) => {
                let session = DigestSaslSession::from_token(
                    auth.protocol().to_string(),
                    auth.server_id().to_string(),
                    token,
                );

                return Ok((auth.clone(), Box::new(session)));
            }
            _ => (),
        }
    }
    Err(HdfsError::NoSASLMechanism)
}

pub(crate) struct SaslReader {
    stream: OwnedReadHalf,
    session: Option<Arc<Mutex<Box<dyn SaslSession>>>>,
    buffer: Bytes,
    response_length_limit: ResponseLengthLimit,
}

impl SaslReader {
    fn new(stream: OwnedReadHalf, response_length_limit: ResponseLengthLimit) -> Self {
        SaslReader {
            stream,
            session: None,
            buffer: Bytes::new(),
            response_length_limit,
        }
    }

    pub(crate) fn response_length_limit(&self) -> ResponseLengthLimit {
        self.response_length_limit
    }

    fn set_session(&mut self, session: Arc<Mutex<Box<dyn SaslSession>>>) {
        self.session = Some(session);
    }

    async fn read_response(&mut self) -> Result<RpcSaslProto> {
        let mut buf = [0u8; 4];
        self.stream.read_exact(&mut buf).await?;

        let msg_length = self
            .response_length_limit
            .validate(i32::from_be_bytes(buf))?;

        let mut buf = BytesMut::zeroed(msg_length);
        self.stream.read_exact(&mut buf).await?;

        let mut bytes = buf.freeze();
        let rpc_response = RpcResponseHeaderProto::decode_length_delimited(&mut bytes)?;
        debug!("RPC response: {:?}", rpc_response);

        match RpcStatusProto::try_from(rpc_response.status).unwrap() {
            RpcStatusProto::Error => {
                return Err(HdfsError::RPCError(
                    rpc_response.exception_class_name().to_string(),
                    rpc_response.error_msg().to_string(),
                ));
            }
            RpcStatusProto::Fatal => {
                return Err(HdfsError::FatalRPCError(
                    rpc_response.exception_class_name().to_string(),
                    rpc_response.error_msg().to_string(),
                ));
            }
            _ => (),
        }

        // An omitted required state must be distinguishable from SUCCESS.
        let mut sasl_response = RpcSaslProto {
            state: -1,
            ..Default::default()
        };
        sasl_response.merge_length_delimited(bytes)?;
        Ok(sasl_response)
    }

    pub(crate) async fn read_exact(&mut self, buf: &mut [u8]) -> Result<usize> {
        if let Some(session) = self.session.clone() {
            let read_len = buf.len();
            let mut bytes_remaining = read_len;
            while bytes_remaining > 0 {
                if !self.buffer.has_remaining() {
                    let response = self.read_response().await?;
                    if response.state() != SaslState::Wrap {
                        todo!();
                    }

                    let decoded = session.lock().unwrap().decode(response.token())?;
                    self.buffer = Bytes::from(decoded)
                }
                let copy_len = usize::min(bytes_remaining, self.buffer.remaining());
                let copy_start = read_len - bytes_remaining;
                self.buffer
                    .copy_to_slice(&mut buf[copy_start..(copy_start + copy_len)]);
                bytes_remaining -= copy_len;
            }

            Ok(read_len)
        } else {
            Ok(self.stream.read_exact(buf).await?)
        }
    }
}

pub(crate) struct SaslWriter {
    stream: OwnedWriteHalf,
    session: Option<Arc<Mutex<Box<dyn SaslSession>>>>,
}

impl SaslWriter {
    fn new(stream: OwnedWriteHalf) -> Self {
        SaslWriter {
            stream,
            session: None,
        }
    }

    fn set_session(&mut self, session: Arc<Mutex<Box<dyn SaslSession>>>) {
        self.session = Some(session);
    }

    fn create_request_header() -> RpcRequestHeaderProto {
        RpcRequestHeaderProto {
            rpc_kind: Some(RpcKindProto::RpcProtocolBuffer as i32),
            // RPC_FINAL_PACKET
            rpc_op: Some(0),
            call_id: SASL_CALL_ID,
            client_id: Vec::new(),
            retry_count: Some(-1),
            ..Default::default()
        }
    }

    async fn send_sasl_message(&mut self, message: &RpcSaslProto) -> io::Result<()> {
        debug!("Sending SASL state {:?}", message.state());

        let header_buf = Self::create_request_header().encode_length_delimited_to_vec();
        let message_buf = message.encode_length_delimited_to_vec();
        let size = (header_buf.len() + message_buf.len()) as u32;

        self.stream.write_all(&size.to_be_bytes()).await?;
        self.stream.write_all(&header_buf).await?;
        self.stream.write_all(&message_buf).await?;
        self.stream.flush().await?;

        Ok(())
    }

    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if let Some(session) = &self.session {
            let mut rpc_sasl = RpcSaslProto {
                state: SaslState::Wrap as i32,
                ..Default::default()
            };

            let encoded = session
                .lock()
                .unwrap()
                .encode(buf)
                .unwrap_or_else(|_| todo!());

            rpc_sasl.token = Some(encoded);

            self.send_sasl_message(&rpc_sasl).await?;
        } else {
            self.stream.write_all(buf).await?
        }
        Ok(())
    }
}

impl std::fmt::Debug for SaslWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaslWriter")
            .field("stream", &self.stream)
            .finish()
    }
}

struct SaslDecryptor {
    session: Arc<Mutex<DigestSaslSession>>,
    size_buffer: [u8; 4],
    response_buffer: Vec<u8>,
    data_buffer: Bytes,
}

impl SaslDecryptor {
    async fn read_more_data(&mut self, stream: &mut BufReader<OwnedReadHalf>) -> Result<()> {
        stream.read_exact(&mut self.size_buffer).await?;
        let msg_length = u32::from_be_bytes(self.size_buffer) as usize;

        // Resize our internal buffer if the message is larger
        if msg_length > self.response_buffer.len() {
            self.response_buffer.resize(msg_length, 0);
        }

        stream
            .read_exact(&mut self.response_buffer[..msg_length])
            .await?;

        self.data_buffer = self
            .session
            .lock()
            .unwrap()
            .decode(&self.response_buffer[..msg_length])?
            .into();

        Ok(())
    }
}

enum DatanodeDecryptor {
    Sasl(SaslDecryptor),
    Cipher(Box<dyn StreamCipher + Send>),
}

pub(crate) struct SaslDatanodeReader {
    stream: BufReader<OwnedReadHalf>,
    decryptor: Option<DatanodeDecryptor>,
}

impl SaslDatanodeReader {
    fn unencrypted(stream: OwnedReadHalf) -> Self {
        Self {
            stream: BufReader::new(stream),
            decryptor: None,
        }
    }

    fn sasl(stream: OwnedReadHalf, session: Arc<Mutex<DigestSaslSession>>) -> Self {
        let decryptor = SaslDecryptor {
            session,
            size_buffer: [0u8; 4],
            response_buffer: Vec::with_capacity(65536),
            data_buffer: Bytes::new(),
        };
        Self {
            stream: BufReader::new(stream),
            decryptor: Some(DatanodeDecryptor::Sasl(decryptor)),
        }
    }

    fn cipher(stream: OwnedReadHalf, cipher: Box<dyn StreamCipher + Send>) -> Self {
        Self {
            stream: BufReader::new(stream),
            decryptor: Some(DatanodeDecryptor::Cipher(cipher)),
        }
    }

    pub(crate) async fn read_exact(&mut self, buf: &mut [u8]) -> Result<usize> {
        match &mut self.decryptor {
            Some(DatanodeDecryptor::Sasl(sasl)) => {
                let read_len = buf.len();
                let mut bytes_remaining = read_len;
                while bytes_remaining > 0 {
                    if !sasl.data_buffer.has_remaining() {
                        sasl.read_more_data(&mut self.stream).await?;
                    }
                    let copy_len = usize::min(bytes_remaining, sasl.data_buffer.remaining());
                    let copy_start = read_len - bytes_remaining;
                    sasl.data_buffer
                        .copy_to_slice(&mut buf[copy_start..(copy_start + copy_len)]);
                    bytes_remaining -= copy_len;
                }

                Ok(read_len)
            }
            Some(DatanodeDecryptor::Cipher(cipher)) => {
                let read_len = self.stream.read_exact(buf).await?;
                cipher.apply_keystream(buf);
                Ok(read_len)
            }
            None => Ok(self.stream.read_exact(buf).await?),
        }
    }

    /// Reads a length delimiter from the stream and then reads that many bytes for a full proto message
    pub(crate) async fn read_proto(&mut self) -> Result<Bytes> {
        match &mut self.decryptor {
            Some(DatanodeDecryptor::Sasl(sasl)) => {
                // assumption is we'll have the whole length in a single message
                if !sasl.data_buffer.has_remaining() {
                    sasl.read_more_data(&mut self.stream).await?;
                }
                let decoded_len = prost::decode_length_delimiter(&mut sasl.data_buffer)?;

                let mut buf = BytesMut::zeroed(decoded_len);
                self.read_exact(&mut buf).await?;
                Ok(buf.freeze())
            }
            Some(DatanodeDecryptor::Cipher(cipher)) => {
                let mut msg_len = BytesMut::with_capacity(10);
                // Known from varint parsing, once we either get 10 bytes or a byte less than 0x80
                // we have enough to decode the length
                while msg_len.len() < 10 {
                    let mut byte = [self.stream.read_u8().await?];
                    cipher.apply_keystream(&mut byte);
                    msg_len.put(&byte[..]);
                    if byte[0] < 0x80 {
                        break;
                    }
                }

                let decoded_len = prost::decode_length_delimiter(&mut msg_len.freeze())?;

                let mut msg_buf = BytesMut::zeroed(decoded_len);
                self.stream.read_exact(&mut msg_buf).await?;
                cipher.apply_keystream(&mut msg_buf);

                Ok(msg_buf.freeze())
            }
            None => {
                let mut buf = self.stream.fill_buf().await?;
                if buf.is_empty() {
                    // The stream has been closed
                    return Err(HdfsError::DataTransferError(
                        "Datanode connection closed while waiting for ack".to_string(),
                    ));
                }

                let decoded_len = prost::decode_length_delimiter(&mut buf)?;
                self.stream
                    .consume(prost::length_delimiter_len(decoded_len));

                let mut msg_buf = BytesMut::zeroed(decoded_len);
                self.stream.read_exact(&mut msg_buf).await?;

                Ok(msg_buf.freeze())
            }
        }
    }
}

enum DatanodeEncryptor {
    Sasl(Arc<Mutex<DigestSaslSession>>),
    Cipher(Box<dyn StreamCipher + Send>),
}

pub(crate) struct SaslDatanodeWriter {
    stream: OwnedWriteHalf,
    encryptor: Option<DatanodeEncryptor>,
}

impl SaslDatanodeWriter {
    fn unencrypted(stream: OwnedWriteHalf) -> Self {
        Self {
            stream,
            encryptor: None,
        }
    }

    fn sasl(stream: OwnedWriteHalf, session: Arc<Mutex<DigestSaslSession>>) -> Self {
        Self {
            stream,
            encryptor: Some(DatanodeEncryptor::Sasl(session)),
        }
    }

    fn cipher(stream: OwnedWriteHalf, cipher: Box<dyn StreamCipher + Send>) -> Self {
        Self {
            stream,
            encryptor: Some(DatanodeEncryptor::Cipher(cipher)),
        }
    }

    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        match &mut self.encryptor {
            Some(DatanodeEncryptor::Sasl(sasl)) => {
                let wrapped = sasl.lock().unwrap().encode(buf)?;
                self.stream.write_u32(wrapped.len() as u32).await?;
                self.stream.write_all(&wrapped).await?;
            }
            Some(DatanodeEncryptor::Cipher(cipher)) => {
                let mut encrypted = vec![0u8; buf.len()];
                cipher.apply_keystream_b2b(buf, &mut encrypted).unwrap();
                self.stream.write_all(&encrypted).await?;
            }
            None => {
                self.stream.write_all(buf).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        Ok(self.stream.flush().await?)
    }
}

pub(crate) struct SaslDatanodeConnection {
    stream: BufStream<TcpStream>,
}

impl SaslDatanodeConnection {
    pub fn create(stream: TcpStream) -> Self {
        Self {
            stream: BufStream::new(stream),
        }
    }

    /// There are a few different paths for negotiating a connection with a DataNode:
    ///
    /// 1. If `dfs.encrypt.data.transfer` is set on the NameNode, always encrypt the session
    ///    and use an encryption key from the NameNode for the negotiation. This will happen
    ///    if `encryption_key` is defined.
    /// 2. If there is no block token
    ///    or the DataNode transfer port is privileged (<= 1024)
    ///    or `dfs.data.transfer.protection` not set,
    ///    we skip the SASL handshake and assume it is trusted.
    /// 3. Otherwise, we do a SAL handshake using the provided block token.
    ///
    /// For cases 1 and 3, we optionally negotiate a cipher to use for encryption instead of
    /// SASL protection mechanisms.
    pub(crate) async fn negotiate(
        mut self,
        datanode_id: &DatanodeIdProto,
        token: &TokenProto,
        encryption_key: Option<&DataEncryptionKeyProto>,
        config: &Configuration,
    ) -> Result<(SaslDatanodeReader, SaslDatanodeWriter)> {
        let mut session = if let Some(key) = encryption_key {
            DigestSaslSession::from_encryption_key("hdfs".to_string(), "0".to_string(), key)
        } else if !config.security_enabled()
            || token.identifier.is_empty()
            || datanode_id.xfer_port <= 1024
            || !config.data_transfer_protection_enabled()
        {
            return self.split(None, None);
        } else {
            DigestSaslSession::from_token(
                "hdfs".to_string(),
                "0".to_string(),
                &token.clone().into(),
            )
        };

        self.stream.write_i32(SASL_TRANSFER_MAGIC_NUMBER).await?;
        self.stream.flush().await?;

        let token_identifier = BlockTokenIdentifier::from_identifier(&token.identifier)?;

        let handshake_secret = if !token_identifier.handshake_secret.is_empty() {
            Some(HandshakeSecretProto {
                bpid: token_identifier.block_pool_id.clone(),
                secret: token_identifier.handshake_secret.clone(),
            })
        } else {
            None
        };

        let message = DataTransferEncryptorMessageProto {
            handshake_secret,
            status: DataTransferEncryptorStatus::Success as i32,
            ..Default::default()
        };

        debug!("Sending data transfer encryptor message: {:?}", message);

        self.stream
            .write_all(&message.encode_length_delimited_to_vec())
            .await?;
        self.stream.flush().await?;

        let response = self.read_sasl_response().await?;
        debug!("Data transfer encryptor response: {:?}", response);

        let (payload, finished) = session.step(response.payload.as_ref().map(|p| &p[..]))?;
        assert!(!finished);

        let cipher_option = if session.supports_encryption() {
            vec![CipherOptionProto {
                suite: CipherSuiteProto::AesCtrNopadding as i32,
                ..Default::default()
            }]
        } else {
            vec![]
        };

        let message = DataTransferEncryptorMessageProto {
            status: DataTransferEncryptorStatus::Success as i32,
            payload: Some(payload),
            cipher_option,
            ..Default::default()
        };

        debug!("Sending data transfer encryptor message: {:?}", message);

        self.stream
            .write_all(&message.encode_length_delimited_to_vec())
            .await?;
        self.stream.flush().await?;

        let response = self.read_sasl_response().await?;
        debug!("Data transfer encryptor response: {:?}", response);

        let (_, finished) = session.step(response.payload.as_ref().map(|p| &p[..]))?;

        assert!(finished);

        if session.has_security_layer() {
            self.split(Some(session), response.cipher_option.first())
        } else {
            self.split(None, None)
        }
    }

    async fn read_sasl_response(&mut self) -> Result<DataTransferEncryptorMessageProto> {
        self.stream.fill_buf().await?;

        let buf = self.stream.fill_buf().await?;
        if buf.is_empty() {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        }
        let msg_length = prost::decode_length_delimiter(buf)?;
        let total_size = msg_length + prost::length_delimiter_len(msg_length);

        let mut response_buf = BytesMut::zeroed(total_size);
        self.stream.read_exact(&mut response_buf).await?;

        Ok(DataTransferEncryptorMessageProto::decode_length_delimited(
            response_buf.freeze(),
        )?)
    }

    fn split(
        self,
        session: Option<DigestSaslSession>,
        cipher_option: Option<&CipherOptionProto>,
    ) -> Result<(SaslDatanodeReader, SaslDatanodeWriter)> {
        let (stream_reader, stream_writer) = self.stream.into_inner().into_split();
        if let Some(cipher) = cipher_option {
            let mut session = session.unwrap();
            match cipher.suite() {
                CipherSuiteProto::AesCtrNopadding => {
                    let in_key = session.decode(cipher.in_key())?;
                    let out_key = session.decode(cipher.out_key())?;

                    // For the client, the in_key is used to encrypt data to send and the out_key is for decrypting incoming data
                    let encryptor = Self::create_aes_cipher(&in_key, cipher.in_iv());
                    let decryptor = Self::create_aes_cipher(&out_key, cipher.out_iv());

                    let reader = SaslDatanodeReader::cipher(stream_reader, decryptor);
                    let writer = SaslDatanodeWriter::cipher(stream_writer, encryptor);
                    Ok((reader, writer))
                }
                c => Err(HdfsError::SASLError(format!("Unsupported cipher {c:?}"))),
            }
        } else if let Some(session) = session {
            let reader_session = Arc::new(Mutex::new(session));
            let writer_session = Arc::clone(&reader_session);
            let reader = SaslDatanodeReader::sasl(stream_reader, reader_session);
            let writer = SaslDatanodeWriter::sasl(stream_writer, writer_session);
            Ok((reader, writer))
        } else {
            Ok((
                SaslDatanodeReader::unencrypted(stream_reader),
                SaslDatanodeWriter::unencrypted(stream_writer),
            ))
        }
    }

    fn create_aes_cipher(key: &[u8], iv: &[u8]) -> Box<dyn StreamCipher + Send> {
        match key.len() * 8 {
            128 => Box::new(Aes128Ctr::new(key.into(), iv.into())),
            192 => Box::new(Aes192Ctr::new(key.into(), iv.into())),
            256 => Box::new(Aes256Ctr::new(key.into(), iv.into())),
            x => panic!("Unsupported AES bit length {x}"),
        }
    }
}

#[cfg(test)]
mod negotiation_tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::net::TcpListener;

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), server.unwrap().0)
    }

    fn config(
        directory: &std::path::Path,
        authentication: &str,
        fallback: Option<&str>,
    ) -> Configuration {
        let mut settings = HashMap::from([(
            "hadoop.security.authentication".to_string(),
            authentication.to_string(),
        )]);
        if let Some(fallback) = fallback {
            settings.insert(
                IPC_CLIENT_FALLBACK_TO_SIMPLE_AUTH_ALLOWED.to_string(),
                fallback.to_string(),
            );
        }
        Configuration::new(
            Some(directory.to_str().unwrap().to_string()),
            Some(settings),
        )
        .unwrap()
    }

    fn message(state: SaslState) -> RpcSaslProto {
        RpcSaslProto {
            state: state as i32,
            ..Default::default()
        }
    }

    fn simple_offer() -> RpcSaslProto {
        RpcSaslProto {
            auths: vec![SaslAuth {
                method: "SIMPLE".to_string(),
                ..Default::default()
            }],
            ..message(SaslState::Negotiate)
        }
    }

    async fn read_request(server: &mut TcpStream) -> RpcSaslProto {
        let mut payload = vec![0; server.read_u32().await.unwrap() as usize];
        server.read_exact(&mut payload).await.unwrap();
        let mut payload = payload.as_slice();
        let header = RpcRequestHeaderProto::decode_length_delimited(&mut payload).unwrap();
        assert_eq!(header.call_id, SASL_CALL_ID);
        RpcSaslProto::decode_length_delimited(&mut payload).unwrap()
    }

    async fn send_reply(server: &mut TcpStream, reply: &RpcSaslProto) {
        send_encoded_reply(server, &reply.encode_length_delimited_to_vec()).await;
    }

    async fn send_encoded_reply(server: &mut TcpStream, reply: &[u8]) {
        let header = RpcResponseHeaderProto {
            call_id: SASL_CALL_ID as u32,
            status: RpcStatusProto::Success as i32,
            ..Default::default()
        };
        let mut payload = header.encode_length_delimited_to_vec();
        payload.extend_from_slice(reply);
        server.write_u32(payload.len() as u32).await.unwrap();
        server.write_all(&payload).await.unwrap();
    }

    fn digest_token_fixture() -> TokenProto {
        let mut identifier = vec![0]; // Writable delegation-token identifier version.
        for value in ["test-owner", "test-renewer", ""] {
            identifier.push(value.len() as u8);
            identifier.extend_from_slice(value.as_bytes());
        }
        identifier.push(0); // issue_date
        identifier.push(0x88); // Positive eight-byte Writable VLong.
        identifier.extend_from_slice(&i64::MAX.to_be_bytes()); // max_date
        identifier.extend_from_slice(&[1, 1]); // sequence_number, master_key_id
        TokenProto {
            identifier,
            password: b"test-delegation-password".to_vec(),
            kind: HDFS_DELEGATION_TOKEN.to_string(),
            service: "test".to_string(),
        }
    }

    fn digest_test_runs_in_child(test_name: &str) -> bool {
        const CHILD_TEST: &str = "CHALK_HDFS_DIGEST_CHILD_TEST";
        let test_name = format!(
            "{}::{test_name}",
            module_path!().split_once("::").unwrap().1
        );
        if let Ok(child_test) = std::env::var(CHILD_TEST) {
            assert_eq!(
                child_test, test_name,
                "unexpected subprocess test selection"
            );
            return true;
        }
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("tokens");
        let credentials = crate::proto::common::CredentialsProto {
            tokens: vec![crate::proto::common::CredentialsKvProto {
                alias: "test".to_string(),
                token: Some(digest_token_fixture()),
                secret: None,
            }],
            secrets: vec![],
        };
        let mut storage = b"HDTS\x01".to_vec();
        credentials.encode_length_delimited(&mut storage).unwrap();
        std::fs::write(&token_path, storage).unwrap();
        // Only the exact-test subprocess receives the credentials and sentinel.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                test_name.as_str(),
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD_TEST, &test_name)
            .env("HADOOP_TOKEN_FILE_LOCATION", token_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let timed_out = loop {
            if child.try_wait().unwrap().is_some() {
                break false;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                break true;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let output = child.wait_with_output().unwrap();
        assert!(
            !timed_out
                && output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
            "DIGEST subprocess failed (timeout={timed_out}):\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    // RFC 2831 section 2.1.2.1, qop=auth and nonce-count 00000001.
    fn digest_auth_proofs(
        username: &str,
        realm: &str,
        password: &str,
        nonce: &str,
        cnonce: &str,
        digest_uri: &str,
    ) -> (String, String) {
        use md5::{Digest, Md5};
        let mut a1 = Md5::digest(format!("{username}:{realm}:{password}")).to_vec();
        a1.extend_from_slice(format!(":{nonce}:{cnonce}").as_bytes());
        let ha1 = hex::encode(Md5::digest(a1));
        let proof = |method| {
            let ha2 = hex::encode(Md5::digest(format!("{method}:{digest_uri}")));
            hex::encode(Md5::digest(format!(
                "{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}"
            )))
        };
        (proof("AUTHENTICATE"), proof(""))
    }

    async fn digest_negotiation_handoff(proof_in_challenge: bool, corrupt_proof: bool) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path(), "kerberos", Some("false"));
        let (client, mut server) = socket_pair().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            let client = async {
                let result = negotiate_sasl_session(client, "test", &config).await;
                if corrupt_proof {
                    assert!(matches!(
                        result,
                        Err(HdfsError::SASLError(reason))
                            if reason == "rspauth from server did not match"
                    ));
                } else {
                    let (user, mut reader, mut writer) = result.unwrap();
                    assert_eq!(user.real_user, None);
                    assert_eq!(user.effective_user, None);
                    writer.write_all(b"request").await.unwrap();
                    let mut data = [0; 8];
                    reader.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"response");
                }
            };
            let server = async {
                let negotiate = read_request(&mut server).await;
                assert_eq!(negotiate.state(), SaslState::Negotiate);
                assert!(negotiate.auths.is_empty());
                assert!(negotiate.token.is_none());
                let auth = SaslAuth {
                    method: "TOKEN".to_string(),
                    mechanism: "DIGEST-MD5".to_string(),
                    protocol: Some("hdfs".to_string()),
                    server_id: Some("test".to_string()),
                    challenge: Some(b"realm=default,nonce=server-nonce,qop=auth".to_vec()),
                };
                let mut offer = simple_offer();
                offer.auths.push(auth.clone());
                send_reply(&mut server, &offer).await;
                let initiate = read_request(&mut server).await;
                assert_eq!(initiate.state(), SaslState::Initiate);
                let mut selected = auth;
                selected.challenge = None;
                assert_eq!(initiate.auths, vec![selected]);
                let response = std::str::from_utf8(initiate.token.as_deref().unwrap()).unwrap();
                let fields: HashMap<_, _> = response
                    .split(',')
                    .map(|field| {
                        let (key, value) = field.split_once('=').unwrap();
                        (key, value.trim_matches('"'))
                    })
                    .collect();
                assert_eq!(fields.len(), 9);
                let token = digest_token_fixture();
                let username = STANDARD.encode(token.identifier);
                let password = STANDARD.encode(token.password);
                assert_eq!(fields["username"], username);
                assert_eq!(fields["realm"], "default");
                assert_eq!(fields["nonce"], "server-nonce");
                assert_eq!(fields["nc"], "00000001");
                assert_eq!(fields["qop"], "auth");
                assert_eq!(fields["digest-uri"], "hdfs/test");
                assert_eq!(fields["charset"], "utf-8");
                assert!(!fields["cnonce"].is_empty());
                let (client_proof, mut server_proof) = digest_auth_proofs(
                    &username,
                    "default",
                    &password,
                    "server-nonce",
                    fields["cnonce"],
                    "hdfs/test",
                );
                assert_eq!(fields["response"], client_proof);
                if corrupt_proof {
                    let replacement = if server_proof.starts_with('0') {
                        "1"
                    } else {
                        "0"
                    };
                    server_proof.replace_range(..1, replacement);
                }
                let reply = RpcSaslProto {
                    state: if proof_in_challenge {
                        SaslState::Challenge
                    } else {
                        SaslState::Success
                    } as i32,
                    token: Some(format!("rspauth={server_proof}").into_bytes()),
                    ..Default::default()
                };
                send_reply(&mut server, &reply).await;
                if corrupt_proof {
                    let mut data = [0; 1];
                    assert_eq!(
                        server.read(&mut data).await.unwrap(),
                        0,
                        "failed proof must close without application data"
                    );
                } else {
                    if proof_in_challenge {
                        let response = read_request(&mut server).await;
                        assert_eq!(response.state(), SaslState::Response);
                        assert_eq!(response.token, Some(vec![]));
                        assert!(response.auths.is_empty());
                        send_reply(
                            &mut server,
                            &RpcSaslProto {
                                state: SaslState::Success as i32,
                                ..Default::default()
                            },
                        )
                        .await;
                    }
                    let mut data = [0; 7];
                    server.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"request");
                    server.write_all(b"response").await.unwrap();
                }
            };
            tokio::join!(client, server);
        })
        .await
        .expect("DIGEST negotiation and application handoff must finish promptly");
    }

    #[tokio::test]
    async fn digest_negotiation_authenticates_and_hands_off_application_data() {
        if !digest_test_runs_in_child(
            "digest_negotiation_authenticates_and_hands_off_application_data",
        ) {
            return;
        }
        // Published RFC 2831 section 4 example checks the independent proof calculator.
        assert_eq!(
            digest_auth_proofs(
                "chris",
                "elwood.innosoft.com",
                "secret",
                "OA6MG9tEQGm2hh",
                "OA6MHXh6VqTrRk",
                "imap/elwood.innosoft.com",
            ),
            (
                "d388dad90d4bbd760a152321f2143af7".to_string(),
                "ea40f60335c427b5527b84dbabcdfffd".to_string()
            )
        );
        for proof_in_challenge in [false, true] {
            digest_negotiation_handoff(proof_in_challenge, false).await;
        }
    }

    #[tokio::test]
    async fn digest_negotiation_rejects_corrupt_server_proof() {
        if !digest_test_runs_in_child("digest_negotiation_rejects_corrupt_server_proof") {
            return;
        }
        digest_negotiation_handoff(false, true).await;
    }

    #[tokio::test]
    async fn secure_connections_require_opt_in_for_simple_fallback() {
        let directory = tempfile::tempdir().unwrap();
        let replies = [
            simple_offer(),
            message(SaslState::Success),
            RpcSaslProto {
                token: Some(Vec::new()),
                ..message(SaslState::Success)
            },
        ];
        for fallback in [None, Some("false")] {
            let config = config(directory.path(), "kerberos", fallback);
            for reply in &replies {
                let (client, mut server) = socket_pair().await;
                send_reply(&mut server, reply).await;
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    negotiate_sasl_session(client, "test", &config),
                )
                .await
                .expect("SIMPLE fallback must be rejected promptly");
                assert!(matches!(
                    result,
                    Err(HdfsError::SASLError(reason))
                        if reason.contains(IPC_CLIENT_FALLBACK_TO_SIMPLE_AUTH_ALLOWED)
                ));
            }
        }
    }

    #[tokio::test]
    async fn opted_in_simple_fallback_hands_off_application_data() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path(), "kerberos", Some("true"));
        for reply in [
            simple_offer(),
            message(SaslState::Success),
            RpcSaslProto {
                token: Some(Vec::new()),
                ..message(SaslState::Success)
            },
        ] {
            let (client, mut server) = socket_pair().await;
            tokio::time::timeout(Duration::from_secs(2), async {
                let client = async {
                    let (user, mut reader, mut writer) =
                        negotiate_sasl_session(client, "test", &config)
                            .await
                            .unwrap();
                    assert_eq!(user.real_user, None);
                    assert!(user.effective_user.is_some());
                    writer.write_all(b"request").await.unwrap();
                    let mut data = [0; 8];
                    reader.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"response");
                };
                let server = async {
                    assert_eq!(
                        read_request(&mut server).await.state(),
                        SaslState::Negotiate
                    );
                    send_reply(&mut server, &reply).await;
                    if reply.state() == SaslState::Negotiate {
                        let initiate = read_request(&mut server).await;
                        assert_eq!(initiate.state(), SaslState::Initiate);
                        assert_eq!(initiate.auths, reply.auths);
                        assert!(initiate.token.is_none());
                    }
                    let mut data = [0; 7];
                    server.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"request");
                    server.write_all(b"response").await.unwrap();
                };
                tokio::join!(client, server);
            })
            .await
            .expect("SIMPLE fallback must hand off without a further SASL acknowledgement");
        }
    }

    #[tokio::test]
    async fn opted_in_simple_fallback_rejects_malformed_negotiation() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path(), "kerberos", Some("true"));
        let mut simple_with_challenge = simple_offer();
        simple_with_challenge.auths[0].challenge = Some(vec![1]);
        let replies = [
            message(SaslState::Challenge),
            message(SaslState::Response),
            simple_with_challenge,
            RpcSaslProto {
                token: Some(vec![1]),
                ..simple_offer()
            },
            RpcSaslProto {
                token: Some(vec![1]),
                ..message(SaslState::Success)
            },
            RpcSaslProto {
                state: i32::MAX,
                ..Default::default()
            },
        ];
        let encoded_replies = replies
            .iter()
            .map(Message::encode_length_delimited_to_vec)
            // A zero-length SASL protobuf omits the required state field.
            .chain([vec![0]]);
        for reply in encoded_replies {
            let (client, mut server) = socket_pair().await;
            send_encoded_reply(&mut server, &reply).await;
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                negotiate_sasl_session(client, "test", &config),
            )
            .await
            .expect("malformed authentication response must finish promptly");
            assert!(matches!(result, Err(HdfsError::SASLError(_))), "{reply:?}");
        }
    }

    #[tokio::test]
    async fn opted_in_simple_fallback_cannot_replace_selected_digest() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path(), "kerberos", Some("true"));
        let token = Token {
            alias: "test".to_string(),
            identifier: b"test-identifier".to_vec(),
            password: b"test-password".to_vec(),
            kind: HDFS_DELEGATION_TOKEN.to_string(),
            service: "test".to_string(),
        };
        let mut offers = simple_offer();
        offers.auths.push(SaslAuth {
            method: "TOKEN".to_string(),
            mechanism: "DIGEST-MD5".to_string(),
            protocol: Some("hdfs".to_string()),
            server_id: Some("test".to_string()),
            challenge: Some(b"realm=default,nonce=server-nonce,qop=auth".to_vec()),
        });

        for reply in [message(SaslState::Success), simple_offer()] {
            let (client, mut server) = socket_pair().await;
            let (reader, writer) = client.into_split();
            let client = negotiate_sasl(
                SaslReader::new(reader, ResponseLengthLimit::Bounded(128 * 1024 * 1024)),
                SaslWriter::new(writer),
                config.fallback_to_simple_auth_allowed(),
                |auths| select_method(auths, Some(&token)),
            );
            let server = async {
                assert_eq!(
                    read_request(&mut server).await.state(),
                    SaslState::Negotiate
                );
                send_reply(&mut server, &offers).await;
                let initiate = read_request(&mut server).await;
                assert_eq!(initiate.state(), SaslState::Initiate);
                assert_eq!(initiate.auths[0].method, "TOKEN");
                assert!(initiate.auths[0].challenge.is_none());
                send_reply(&mut server, &reply).await;
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client, server)
            })
            .await
            .expect("an incomplete DIGEST session must finish with an error promptly");
            assert!(matches!(result, Err(HdfsError::SASLError(_))), "{reply:?}");
        }
    }

    #[tokio::test]
    async fn explicitly_configured_simple_connections_skip_sasl() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path(), "simple", None);
        let (client, mut server) = socket_pair().await;
        let (_, reader, writer) = negotiate_sasl_session(client, "test", &config)
            .await
            .unwrap();
        assert!(reader.session.is_none());
        assert!(writer.session.is_none());
        server.write_all(b"application data").await.unwrap();
        let mut reader = reader;
        let mut data = [0; 16];
        reader.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"application data");
    }

    fn response_limit_config(directory: &std::path::Path, limit: usize) -> Configuration {
        Configuration::new(
            Some(directory.to_str().unwrap().to_string()),
            Some(HashMap::from([
                (
                    "hadoop.security.authentication".to_string(),
                    "kerberos".to_string(),
                ),
                (
                    "ipc.client.fallback-to-simple-auth-allowed".to_string(),
                    "true".to_string(),
                ),
                ("ipc.maximum.response.length".to_string(), limit.to_string()),
            ])),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn sasl_response_length_rejects_prefix_without_body() {
        let directory = tempfile::tempdir().unwrap();
        let config = response_limit_config(directory.path(), 8);
        for length in [9i32, 0, -1, i32::MIN] {
            let (client, mut server) = socket_pair().await;
            server.write_all(&length.to_be_bytes()).await.unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                negotiate_sasl_session(client, "test", &config),
            )
            .await
            .expect("invalid prefix must fail without waiting for a body");
            assert!(
                matches!(result, Err(HdfsError::IOError(error)) if error.kind() == io::ErrorKind::InvalidData)
            );
        }
    }

    #[tokio::test]
    async fn sasl_response_length_accepts_boundary_and_rejects_truncation() {
        let directory = tempfile::tempdir().unwrap();
        let reply = message(SaslState::Success);
        let header = RpcResponseHeaderProto {
            call_id: SASL_CALL_ID as u32,
            status: RpcStatusProto::Success as i32,
            ..Default::default()
        };
        let length = header.encoded_len()
            + prost::length_delimiter_len(header.encoded_len())
            + reply.encoded_len()
            + prost::length_delimiter_len(reply.encoded_len());
        let config = response_limit_config(directory.path(), length);
        let (client, mut server) = socket_pair().await;
        send_reply(&mut server, &reply).await;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            negotiate_sasl_session(client, "test", &config),
        )
        .await
        .expect("response at the configured limit must finish");
        assert!(result.is_ok());

        let (client, mut server) = socket_pair().await;
        server
            .write_all(&(length as i32).to_be_bytes())
            .await
            .unwrap();
        server.write_all(&[0]).await.unwrap();
        server.shutdown().await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            negotiate_sasl_session(client, "test", &config),
        )
        .await
        .expect("truncated response must finish");
        assert!(
            matches!(result, Err(HdfsError::IOError(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
}
