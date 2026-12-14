package org.bouncycastle.x509.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertPath;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Iterator;
import java.util.List;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V2TBSCertListGenerator;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.i18n.ErrorBundle;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Properties;
import org.bouncycastle.x509.PKIXCertPathReviewer;

/**
 * PKIXCertPathReviewer may only fetch a CRL from a certificate's CRL distribution point when
 * org.bouncycastle.x509.enableCRLDP is set, as CertPathValidator and X509RevocationChecker
 * require, and only for a certificate whose issuer chain passed every check back to a trust
 * anchor - not for one issued under an end entity certificate or a revoked intermediate. A CRL
 * that is fetched has to cover the certificate, a distribution point carrying only cRLIssuer is
 * passed over rather than failing the review, and a stalled server cannot hold the review.
 * A local server records whether a connection arrived, and can serve a CRL.
 */
public class PKIXCertPathReviewerCrlDistPointTest
    extends TestCase
{
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    private static final AlgorithmIdentifier SIG_ALG = new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256);

    private static final String FETCH_DISABLED = "CertPathReviewer.crlDistPtFetchDisabled";
    private static final String FETCH_UNTRUSTED = "CertPathReviewer.crlDistPtFetchUntrusted";
    private static final String LOAD_ERROR = "CertPathReviewer.loadCrlDistPointError";
    private static final String ONLINE_VALID = "CertPathReviewer.onlineValidCRL";
    private static final String ONLINE_OUT_OF_SCOPE = "CertPathReviewer.onlineCRLOutOfScope";
    private static final String NOT_REVOKED = "CertPathReviewer.notRevoked";
    private static final String NO_VALID_CRL = "CertPathReviewer.noValidCrlFound";
    private static final String NO_CA_CERT = "CertPathReviewer.noCACert";
    private static final String CERT_REVOKED = "CertPathReviewer.certRevoked";

    public void setUp()
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
        System.getProperties().remove(Properties.X509_ENABLE_CRLDP);
    }

    public void tearDown()
    {
        System.getProperties().remove(Properties.X509_ENABLE_CRLDP);
    }

    public void testNoFetchByDefault()
        throws Exception
    {
        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            assertTrue(review(f).contains(FETCH_DISABLED));
            assertEquals("connection made with CRLDP fetching disabled", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    public void testNoFetchForUntrustedChain()
        throws Exception
    {
        System.setProperty(Properties.X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.UNTRUSTED);

            assertTrue(review(f).contains(FETCH_UNTRUSTED));
            assertEquals("connection made for a chain with no trust anchor", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * The issuer verifies back to the anchor, but is an end entity certificate: the leaf's
     * signature checks out and the chain still carries an error above it.
     */
    public void testNoFetchUnderEndEntityIssuer()
        throws Exception
    {
        System.setProperty(Properties.X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.VIA_END_ENTITY);

            List ids = review(f);
            assertTrue(ids.contains(NO_CA_CERT));
            assertTrue(ids.contains(FETCH_UNTRUSTED));
            assertFalse(ids.contains(LOAD_ERROR));

            assertEquals("connection made for a certificate issued under an end entity certificate", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * The intermediate is a proper CA under the anchor, but a CRL in the local store revokes it.
     */
    public void testNoFetchUnderRevokedIssuer()
        throws Exception
    {
        System.setProperty(Properties.X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.VIA_REVOKED_CA);

            List ids = review(f);
            assertTrue(ids.contains(CERT_REVOKED));
            assertTrue(ids.contains(FETCH_UNTRUSTED));
            assertFalse(ids.contains(LOAD_ERROR));

            assertEquals("connection made for a certificate issued under a revoked CA", 0, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    public void testFetchWhenEnabledAndTrusted()
        throws Exception
    {
        System.setProperty(Properties.X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            List ids = review(f);
            assertTrue(ids.contains(LOAD_ERROR));
            assertFalse(ids.contains(FETCH_DISABLED) || ids.contains(FETCH_UNTRUSTED));

            assertEquals(1, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * A fetched CRL has to cover the certificate under the RFC 5280 sec. 6.3.3 rules: one whose
     * issuing distribution point names the certificate's distribution point is used, one naming
     * another distribution point is passed over and the review ends with no valid CRL found rather
     * than with the certificate not revoked.
     */
    public void testFetchedCrlMustCoverCertificate()
        throws Exception
    {
        System.setProperty(Properties.X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(false);
        try
        {
            Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);

            server.setBody(f.crl(server.getUrl()).getEncoded());

            List ids = review(f);
            assertTrue(ids.contains(ONLINE_VALID));
            assertTrue(ids.contains(NOT_REVOKED));
            assertFalse(ids.contains(NO_VALID_CRL));

            server.setBody(f.crl("http://127.0.0.1:1/other-partition").getEncoded());

            ids = review(f);
            assertTrue(ids.contains(ONLINE_OUT_OF_SCOPE));
            assertTrue(ids.contains(NO_VALID_CRL));
            assertFalse(ids.contains(ONLINE_VALID) || ids.contains(NOT_REVOKED));

            assertEquals(2, server.getConnectionCount());
        }
        finally
        {
            server.close();
        }
    }

    /**
     * RFC 5280 sec. 4.2.1.13 lets a DistributionPoint carry cRLIssuer and no distributionPoint;
     * the review has to complete rather than throw.
     */
    public void testCrlIssuerOnlyDistributionPoint()
        throws Exception
    {
        Fixture f = new Fixture(null, Fixture.CRL_ISSUER_ONLY);

        List ids = review(f);
        assertTrue(ids.contains(NO_VALID_CRL));
        assertFalse(ids.contains(FETCH_DISABLED));
    }

    public void testStalledServerTimesOut()
        throws Exception
    {
        System.setProperty(Properties.X509_ENABLE_CRLDP, "true");

        LocalServer server = new LocalServer(true);
        try
        {
            final Fixture f = new Fixture(server.getUrl(), Fixture.TRUSTED);
            final List[] results = new List[1];

            Thread reviewer = new Thread()
            {
                public void run()
                {
                    try
                    {
                        results[0] = review(f);
                    }
                    catch (Exception e)
                    {
                        // results[0] stays null
                    }
                }
            };
            reviewer.setDaemon(true);
            reviewer.start();
            reviewer.join(60000);

            assertFalse("reviewer still waiting on a stalled server", reviewer.isAlive());
            assertNotNull(results[0]);
            assertTrue(results[0].contains(LOAD_ERROR));
        }
        finally
        {
            server.close();
        }
    }

    /**
     * @return the ids of every notification and error the review produced, for all certificates.
     */
    private static List review(Fixture f)
        throws Exception
    {
        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer(f.path, f.params);
        reviewer.isValidCertPath();

        List ids = new ArrayList();
        List[][] bundles = new List[][]{ reviewer.getNotifications(), reviewer.getErrors() };
        for (int b = 0; b != bundles.length; b++)
        {
            for (int i = 0; i != bundles[b].length; i++)
            {
                for (Iterator it = bundles[b][i].iterator(); it.hasNext();)
                {
                    ids.add(((ErrorBundle)it.next()).getId());
                }
            }
        }
        return ids;
    }

    /**
     * Counts the connections it accepts, and either answers each with the body it was given (a
     * 404 when it has none) or holds it open without a response.
     */
    private static class LocalServer
        extends Thread
    {
        private final ServerSocket serverSocket;
        private final boolean stall;
        private final List held = Collections.synchronizedList(new ArrayList());
        private int connectionCount;
        private byte[] body;

        LocalServer(boolean stall)
            throws IOException
        {
            this.serverSocket = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
            this.stall = stall;
            setDaemon(true);
            start();
        }

        String getUrl()
        {
            return "http://127.0.0.1:" + serverSocket.getLocalPort() + "/crl";
        }

        synchronized int getConnectionCount()
        {
            return connectionCount;
        }

        synchronized void setBody(byte[] body)
        {
            this.body = body;
        }

        private synchronized byte[] getBody()
        {
            return body;
        }

        public void run()
        {
            try
            {
                for (;;)
                {
                    Socket s = serverSocket.accept();
                    synchronized (this)
                    {
                        connectionCount++;
                    }
                    if (stall)
                    {
                        held.add(s);
                        continue;
                    }

                    InputStream in = s.getInputStream();
                    int state = 0;
                    int b;
                    while (state < 4 && (b = in.read()) >= 0)
                    {
                        state = (b == ((state % 2 == 0) ? '\r' : '\n')) ? state + 1 : 0;
                    }
                    OutputStream out = s.getOutputStream();
                    byte[] content = getBody();
                    if (content == null)
                    {
                        out.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    }
                    else
                    {
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: "
                            + content.length + "\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
                        out.write(content);
                    }
                    out.flush();
                    s.close();
                }
            }
            catch (IOException e)
            {
                // server closed
            }
        }

        void close()
            throws IOException
        {
            serverSocket.close();
            synchronized (held)
            {
                for (Iterator it = held.iterator(); it.hasNext();)
                {
                    ((Socket)it.next()).close();
                }
            }
        }
    }

    private static class Fixture
    {
        /** anchor issues the leaf. */
        static final int TRUSTED = 0;
        /** an unrelated self-signed CA issues the leaf; the path carries it and chains to nothing. */
        static final int UNTRUSTED = 1;
        /** anchor issues an end entity certificate, which issues the leaf. */
        static final int VIA_END_ENTITY = 2;
        /** anchor issues a CA certificate it has revoked in a CRL on the local store, which issues the leaf. */
        static final int VIA_REVOKED_CA = 3;
        /** anchor issues the leaf, whose single distribution point carries only cRLIssuer. */
        static final int CRL_ISSUER_ONLY = 4;

        final CertPath path;
        final PKIXParameters params;

        private final X500Name anchorName;
        private final KeyPair anchorKp;

        Fixture(String crlDistPoint, int mode)
            throws Exception
        {
            KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC", BC);
            kpGen.initialize(256);
            anchorKp = kpGen.generateKeyPair();
            KeyPair otherKp = kpGen.generateKeyPair();
            KeyPair midKp = kpGen.generateKeyPair();
            KeyPair eeKp = kpGen.generateKeyPair();

            anchorName = new X500Name("CN=CRLDP Test Anchor");
            X500Name otherName = new X500Name("CN=CRLDP Test Unrelated CA");
            X500Name midName = new X500Name("CN=CRLDP Test Intermediate");

            X509Certificate anchorCert = caCert(anchorName, anchorKp.getPrivate(), anchorName, anchorKp.getPublic(), BigInteger.valueOf(1));
            X509Certificate otherCert = caCert(otherName, otherKp.getPrivate(), otherName, otherKp.getPublic(), BigInteger.valueOf(1));

            X500Name issuerName;
            PrivateKey issuerKey;
            X509Certificate midCert = null;
            X509CRL localCrl = null;
            switch (mode)
            {
            case UNTRUSTED:
                issuerName = otherName;
                issuerKey = otherKp.getPrivate();
                midCert = otherCert;
                break;
            case VIA_END_ENTITY:
                midCert = endEntityCert(anchorName, anchorKp.getPrivate(), midName, midKp.getPublic(), null, BigInteger.valueOf(3));
                issuerName = midName;
                issuerKey = midKp.getPrivate();
                break;
            case VIA_REVOKED_CA:
                midCert = caCert(anchorName, anchorKp.getPrivate(), midName, midKp.getPublic(), BigInteger.valueOf(3));
                issuerName = midName;
                issuerKey = midKp.getPrivate();
                localCrl = crl(null, midCert.getSerialNumber());
                break;
            default:
                issuerName = anchorName;
                issuerKey = anchorKp.getPrivate();
            }

            DistributionPoint dp;
            if (mode == CRL_ISSUER_ONLY)
            {
                dp = new DistributionPoint(null, null, new GeneralNames(new GeneralName(GeneralName.directoryName, anchorName)));
            }
            else
            {
                GeneralNames dpNames = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlDistPoint));
                dp = new DistributionPoint(new DistributionPointName(dpNames), null, null);
            }
            X509Certificate eeCert = endEntityCert(issuerName, issuerKey, new X500Name("CN=CRLDP Test EE"), eeKp.getPublic(), dp, BigInteger.valueOf(2));

            List certList = new ArrayList();
            certList.add(eeCert);
            if (midCert != null)
            {
                certList.add(midCert);
            }
            path = CertificateFactory.getInstance("X.509", BC).generateCertPath(certList);

            params = new PKIXParameters(Collections.singleton(new TrustAnchor(anchorCert, null)));
            params.setRevocationEnabled(true);
            if (localCrl != null)
            {
                params.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(Collections.singleton(localCrl)), BC));
            }
        }

        /**
         * An in-date CRL from the anchor with no entries, carrying an issuing distribution point
         * naming the passed in URL when there is one.
         */
        X509CRL crl(String issuingDistPointUrl)
            throws Exception
        {
            return crl(issuingDistPointUrl, null);
        }

        private X509CRL crl(String issuingDistPointUrl, BigInteger revokedSerial)
            throws Exception
        {
            long now = System.currentTimeMillis();
            V2TBSCertListGenerator gen = new V2TBSCertListGenerator();
            gen.setSignature(SIG_ALG);
            gen.setIssuer(anchorName);
            gen.setThisUpdate(new Time(new Date(now - 60000L)));
            gen.setNextUpdate(new Time(new Date(now + 3600000L)));
            if (revokedSerial != null)
            {
                gen.addCRLEntry(new ASN1Integer(revokedSerial), new Time(new Date(now - 60000L)), CRLReason.keyCompromise);
            }
            if (issuingDistPointUrl != null)
            {
                GeneralNames idpNames = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, issuingDistPointUrl));
                ExtensionsGenerator extGen = new ExtensionsGenerator();
                extGen.addExtension(Extension.issuingDistributionPoint, true,
                    new IssuingDistributionPoint(new DistributionPointName(idpNames), false, false));
                gen.setExtensions(extGen.generate());
            }

            byte[] encoding = signed(gen.generateTBSCertList(), anchorKp.getPrivate());

            return (X509CRL)CertificateFactory.getInstance("X.509", BC).generateCRL(new ByteArrayInputStream(encoding));
        }

        private static X509Certificate caCert(X500Name issuerName, PrivateKey issuerKey, X500Name name, PublicKey pub, BigInteger serial)
            throws Exception
        {
            ExtensionsGenerator extGen = new ExtensionsGenerator();
            extGen.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            extGen.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

            return cert(issuerName, issuerKey, name, pub, serial, extGen);
        }

        private static X509Certificate endEntityCert(X500Name issuerName, PrivateKey issuerKey, X500Name name, PublicKey pub,
            DistributionPoint dp, BigInteger serial)
            throws Exception
        {
            ExtensionsGenerator extGen = new ExtensionsGenerator();
            extGen.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            extGen.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            if (dp != null)
            {
                extGen.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[]{ dp }));
            }

            return cert(issuerName, issuerKey, name, pub, serial, extGen);
        }

        private static X509Certificate cert(X500Name issuerName, PrivateKey issuerKey, X500Name name, PublicKey pub,
            BigInteger serial, ExtensionsGenerator extGen)
            throws Exception
        {
            long now = System.currentTimeMillis();
            V3TBSCertificateGenerator gen = new V3TBSCertificateGenerator();
            gen.setSerialNumber(new ASN1Integer(serial));
            gen.setSignature(SIG_ALG);
            gen.setIssuer(issuerName);
            gen.setSubject(name);
            gen.setStartDate(new Time(new Date(now - 3600000L)));
            gen.setEndDate(new Time(new Date(now + 3600000L)));
            gen.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(pub.getEncoded()));
            gen.setExtensions(extGen.generate());

            byte[] encoding = signed(gen.generateTBSCertificate(), issuerKey);

            return (X509Certificate)CertificateFactory.getInstance("X.509", BC).generateCertificate(new ByteArrayInputStream(encoding));
        }

        private static byte[] signed(ASN1Encodable tbs, PrivateKey key)
            throws Exception
        {
            Signature sig = Signature.getInstance("SHA256withECDSA", BC);
            sig.initSign(key);
            sig.update(tbs.toASN1Primitive().getEncoded(ASN1Encoding.DER));

            ASN1EncodableVector v = new ASN1EncodableVector();
            v.add(tbs);
            v.add(SIG_ALG);
            v.add(new DERBitString(sig.sign()));

            return new DERSequence(v).getEncoded(ASN1Encoding.DER);
        }
    }
}
