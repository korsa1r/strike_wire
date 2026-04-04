#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QtTest>
#include <cstdio>

#include "test_packet_store.h"
#include "test_parser_chain.h"
#include "test_tcp_reassembler.h"
#include "test_rules_engine.h"
#include "test_pcap_file.h"
#include "test_sni_extractor.h"
#include "test_capture_filter.h"
#include "test_tls_decryptor.h"
#include "test_session_manager.h"
#include "test_http_parser.h"
#include "test_http2_parser.h"

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);

    int failed = 0;
    int passed = 0;

    QString logFile = QDir::tempPath() + "/strike_wire_test.log";

    auto run = [&](QObject *test, const char *name) {
        std::printf("\n========== %s ==========\n", name);
        std::fflush(stdout);

        QStringList args;
        args << "test" << "-o" << logFile + ",txt";

        int result = QTest::qExec(test, args);

        QFile f(logFile);
        if (f.open(QIODevice::ReadOnly)) {
            QByteArray content = f.readAll();
            f.close();
            std::fwrite(content.constData(), 1, content.size(), stdout);
            std::fflush(stdout);
        }

        if (result != 0)
            ++failed;
        else
            ++passed;
    };

    TestPacketStore      testStore;
    TestParserChain      testParser;
    TestTcpReassembler   testReassembler;
    TestRulesEngine      testRules;
    TestPcapFile         testPcap;
    TestSniExtractor     testSni;
    TestCaptureFilter    testFilter;
    TestTlsDecryptor     testDecryptor;
    TestSessionManager   testSession;
    TestHttpParser       testHttp;
    TestHttp2Parser      testHttp2;

    run(&testStore,       "PacketStore");
    run(&testParser,      "ParserChain");
    run(&testReassembler, "TcpReassembler");
    run(&testRules,       "RulesEngine");
    run(&testPcap,        "PcapFile");
    run(&testSni,         "SniExtractor");
    run(&testFilter,      "CaptureFilter");
    run(&testDecryptor,   "TlsDecryptor");
    run(&testSession,     "SessionManager");
    run(&testHttp,        "HttpParser");
    run(&testHttp2,       "Http2Parser");

    QFile::remove(logFile);

    std::printf("\n================================\n");
    std::printf("  Test suites passed: %d\n", passed);
    std::printf("  Test suites failed: %d\n", failed);
    std::printf("================================\n");

    return failed;
}
