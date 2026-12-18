//
// Created by Vishal on 17/12/26.
//

#ifndef RASP_PROBES_H
#define RASP_PROBES_H

namespace rasp {

    bool probe_root_clean();
    bool probe_tracer_clean();
    bool probe_maps_clean();
    bool probe_all_runtime_clean();

} // namespace rasp

#endif // RASP_PROBES_H