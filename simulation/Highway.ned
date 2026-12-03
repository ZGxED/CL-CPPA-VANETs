// CL-CPPA v2 in a vehicular network: a circular multi-lane road (drawn
// unrolled), vehicles broadcasting signed beacons, attackers, RSUs, and the
// TA back end. All signing, verification, tracing and CRLs use the real
// library in ../src.

simple Medium
{
    parameters:
        double range @unit(m) = default(300m);       // radio range
        double roadLength @unit(m) = default(2000m);
        double bitrate @unit(bps) = default(6Mbps);   // 802.11p default rate
        double lossBase = default(0.01);              // loss probability at 0 m
        double lossEdge = default(0.2);               // extra loss at full range
        @display("i=device/antenna;p=60,-60");
}

simple Authority
{
    parameters:
        double epochLen @unit(s) = default(300s);     // pseudonym epoch L
        double horizon @unit(s) = default(60s);       // issue pseudonyms up to here
        double traceDelay @unit(s) = default(1s);     // report -> trace (judge, admin)
        double backhaulDelay @unit(s) = default(10ms);
        @signal[reportToCrl](type=simtime_t);
        @statistic[reportToCrl](record=max,vector);
        @display("i=device/server;p=150,-60");
}

simple Rsu
{
    parameters:
        double crlInterval @unit(s) = default(1s);
        @display("i=device/accesspoint");
    gates:
        input backhaulIn @directIn;
}

simple Vehicle
{
    parameters:
        string role = default("honest");   // honest|forger|replayer|modifier|sybil|misbehaving
        volatile double speed @unit(mps) = default(uniform(20mps, 35mps));
        double beaconInterval @unit(s) = default(100ms);   // 10 Hz
        int fullEvery = default(10);        // full beacon every N, cached mode otherwise
        double deltaT @unit(s) = default(1s);
        string verifyMode = default("single");   // single | batch
        int batchMax = default(64);
        double batchWait @unit(s) = default(5ms);
        // Service times = benchmark medians (results/bench.csv, i7-13650HX).
        double tVerifyCachedUs = default(54.6);
        double tVerifyFirstUs = default(115.7);
        double tCheapUs = default(0.1);
        double tSignUs = default(1.3);
        string batchTableUs = default("10:39.8 25:37.9 50:37.4 100:37.2 200:38.1");
        double cpuSlowdown = default(1);    // >1: what-if slower on-board CPU (not measured)
        // attackers
        double replayDelayMin @unit(s) = default(100ms);
        double replayDelayMax @unit(s) = default(2s);
        double captureProb = default(0.2);
        double misbehaveAt @unit(s) = default(15s);
        @signal[e2eDelay](type=simtime_t);
        @signal[procDelay](type=simtime_t);
        @signal[queueLength](type=long);
        @signal[batchSize](type=long);
        @statistic[e2eDelay](record=mean,max,histogram);
        @statistic[procDelay](record=mean,max);
        @statistic[queueLength](record=timeavg,max,vector);
        @statistic[batchSize](record=mean,max);
        @display("i=block/circle,#2060c0,60;is=vs");
    gates:
        input radioIn @directIn;
}

network Highway
{
    parameters:
        int numVehicles = default(30);
        int numForgers = default(0);
        int numReplayers = default(0);
        int numModifiers = default(0);
        int numSybils = default(0);
        int numMisbehaving = default(0);
        int numRsus = default(2);
        double displayScale = default(0.5);   // pixels per metre
        @display("bgb=1100,120");
    submodules:
        medium: Medium;
        authority: Authority;
        rsu[numRsus]: Rsu;
        vehicle[numVehicles]: Vehicle { role = "honest"; }
        forger[numForgers]: Vehicle { role = "forger"; }
        replayer[numReplayers]: Vehicle { role = "replayer"; }
        modifier[numModifiers]: Vehicle { role = "modifier"; }
        sybil[numSybils]: Vehicle { role = "sybil"; }
        misbehaving[numMisbehaving]: Vehicle { role = "misbehaving"; }
}
