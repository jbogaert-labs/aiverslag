package be.jbogaert.aiverslag;

import android.app.job.JobParameters;
import android.app.job.JobService;

/** Elke ~15 minuten (Android bepaalt het exacte moment): nieuwe noodmeldingen ophalen. */
public class PollJob extends JobService {
    @Override
    public boolean onStartJob(final JobParameters params) {
        new Thread(new Runnable() {
            public void run() {
                try { Poller.run(getApplicationContext()); }
                finally { jobFinished(params, false); }
            }
        }, "aiverslag-poll").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) { return true; }
}
