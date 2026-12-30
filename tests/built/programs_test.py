# SPDX-License-Identifier: Apache-2.0
"""Runs each program of programs/, and those launchd has for libxpc, with the libraries that were built, for each processor (bench.py)."""

import concurrent.futures
import os
import tempfile
import unittest

import bench


class Programs(unittest.TestCase):
    def test_o_fr6_the_functions_answer_as_they_should_on_each_processor(self):
        self.assertTrue(bench.BUILT, "nothing was built")
        jobs = [(processor, source) for processor in bench.BUILT
                for folder in (bench.HERE / "programs", bench.WORK / "src/launchd/tests/programs")
                for source in sorted(folder.iterdir())]

        def one(job):
            processor, source = job
            with tempfile.TemporaryDirectory() as folder:
                return bench.Bench(processor, bench.compiled(processor, source, folder), folder).run()

        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            for (processor, source), (ended, said) in zip(jobs, pool.map(one, jobs)):
                with self.subTest(f"{source.name} on {processor}"):
                    self.assertEqual((ended, said), (0, ""), said)


if __name__ == "__main__":
    unittest.main()
