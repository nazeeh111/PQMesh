import unittest

import sim


class Trials(unittest.TestCase):
    env = (1, 60, 13312, 1)
    good = (0, [(bytes([255])*sim.CAP, bytes(60))])

    def test_cold_and_warm(self):
        p = (416, 400, 6, 1, 1)
        cold, warm, miss, recovery = [dict(zip(sim.FIELDS, sim.run(p, self.env, self.good, m)))
                                      for m in sim.MODES]
        for row in (cold, warm, miss):
            self.assertEqual([row[k] for k in ['ok','retry','kem','sign','verify']], [1,0,3,2,2])
            self.assertLessEqual(row['peak'], self.env[2])
        self.assertEqual(cold['udp'], warm['udp'])
        self.assertEqual((cold['parse'],warm['parse'],miss['parse']), (2,0,2))
        self.assertEqual([recovery[k] for k in ['ok','kem','sign','verify','parse']], [1,5,3,2,2])

    def test_timeout(self):
        bad = (0, [(bytes(sim.CAP), bytes(60))])
        row = dict(zip(sim.FIELDS, sim.run(sim.BASE, self.env, bad, 'first')))
        self.assertEqual((row['ok'], row['ms'], row['kem'], row['sign']), (0,sim.CAP,1,0))

    def test_reject(self):
        self.assertEqual(sim.run(sim.BASE, (1,60,2000,1), self.good, 'warm')[-1], 1)

    def test_retransmit(self):
        samples = bytearray([255])*sim.CAP
        samples[::4] = bytes([0]) * (sim.CAP // 4)
        samples[120:] = bytes([255])*(sim.CAP - 120)
        trace = (0, [(samples, bytes(60))])
        row = dict(zip(sim.FIELDS, sim.run(sim.BASE, self.env, trace, 'warm')))
        self.assertEqual((row['ok'],row['retry'],row['kem'],row['sign']), (1,1,3,2))


if __name__ == '__main__':
    unittest.main()
